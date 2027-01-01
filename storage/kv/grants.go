package kv

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"

	ax "github.com/apus-run/authxly"
	port "github.com/apus-run/authxly/store"
)

// Per-owner linked indexes let a KV backend paginate and remove a grant
// without scanning unrelated owners or rewriting a growing list.
type grantLink struct{ Prev, Next ax.GrantID }

func grantOwners(g ax.Grant) []string {
	var keys []string
	if g.Subject != "" {
		keys = append(keys, "s"+string(g.Subject))
	}
	if g.ClientID != "" {
		keys = append(keys, "c"+string(g.ClientID))
	}
	if g.SessionRef != "" {
		keys = append(keys, "r"+string(g.SessionRef))
	}
	return keys
}

func grantList(owner string) string { return "owner/" + fingerprint(owner) + "/" }
func (t *mutation) indexGrant(c context.Context, g ax.Grant) error {
	for _, owner := range grantOwners(g) {
		// A blind append allocates its position at publication. Never
		// observe the hot queue or change the legacy client list here.
		if owner[0] == 'c' {
			q := clientQueue(g.ClientID)
			if err := t.tx.Push(c, port.Job{Queue: q, ID: clientJobID(t.ns, q, g.ID), Item: []byte(g.ID)}); err != nil {
				return err
			}
			continue
		}
		prefix := grantList(owner)
		var head ax.GrantID
		if _, err := load(c, t.tx, prefix, &head); err != nil {
			return err
		}
		if head != "" {
			l, err := lookup[grantLink](c, t.tx, prefix+string(head))
			if err != nil {
				return err
			}
			l.Prev = g.ID
			if err := put(c, t.tx, prefix+string(head), l); err != nil {
				return err
			}
		}
		if err := put(c, t.tx, prefix+string(g.ID), grantLink{Next: head}); err != nil {
			return err
		}
		if err := put(c, t.tx, prefix, g.ID); err != nil {
			return err
		}
	}
	return nil
}

func unlinkGrant(c context.Context, t Tx, ns string, g ax.Grant) error {
	for _, owner := range grantOwners(g) {
		prefix := grantList(owner)
		var l grantLink
		found, err := load(c, t, prefix+string(g.ID), &l)
		if err != nil {
			return err
		}
		if !found {
			if owner[0] != 'c' {
				return ax.ErrNotFound
			}
			if err := removeClientJob(c, t, ns, g); err != nil {
				return err
			}
			continue
		}
		if l.Prev == "" {
			if l.Next == "" {
				err = t.Delete(c, prefix)
			} else {
				err = put(c, t, prefix, l.Next)
			}
		} else {
			prev, e := lookup[grantLink](c, t, prefix+string(l.Prev))
			if e != nil {
				return e
			}
			prev.Next = l.Next
			err = put(c, t, prefix+string(l.Prev), prev)
		}
		if err != nil {
			return err
		}
		if l.Next != "" {
			next, e := lookup[grantLink](c, t, prefix+string(l.Next))
			if e != nil {
				return e
			}
			next.Prev = l.Prev
			if err = put(c, t, prefix+string(l.Next), next); err != nil {
				return err
			}
		}
		if err = t.Delete(c, prefix+string(g.ID)); err != nil {
			return err
		}
	}
	if g.FamilyID != "" {
		if err := t.Delete(c, "current/"+string(g.ID)); err != nil {
			return err
		}
		return t.Delete(c, "family/"+string(g.FamilyID))
	}
	return nil
}

// Queue cursors advance past a position even if that job has been removed.
// List cursors point at the next live link and may conflict with cleanup.
type grantCursor struct {
	queue bool
	after uint64
	next  ax.GrantID
}

func parseGrantCursor(cursor, scope string, client bool) (grantCursor, error) {
	if cursor == "" {
		return grantCursor{queue: client}, nil
	}
	parts := strings.SplitN(cursor, ".", 4)
	var raw string
	switch {
	case len(parts) == 2 && parts[0] == scope: // v1.0.0 and v1.0.1
		raw = parts[1]
	case len(parts) == 4 && parts[0] == "v1" && parts[1] == scope:
		raw = parts[3]
		if parts[2] == "q" && client {
			n, err := strconv.ParseUint(raw, 10, 64)
			if err != nil || n == 0 || strconv.FormatUint(n, 10) != raw {
				return grantCursor{}, ax.ErrInvalid
			}
			return grantCursor{queue: true, after: n}, nil
		}
		if parts[2] != "l" {
			return grantCursor{}, ax.ErrInvalid
		}
	default:
		return grantCursor{}, ax.ErrInvalid
	}
	id, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil || len(id) == 0 || !utf8.Valid(id) || base64.RawURLEncoding.EncodeToString(id) != raw {
		return grantCursor{}, ax.ErrInvalid
	}
	return grantCursor{next: ax.GrantID(id)}, nil
}

func (r records) Grants(c context.Context, q ax.GrantQuery) (ax.GrantPage, error) {
	var page ax.GrantPage
	if q.Limit < 0 || q.Limit > 500 {
		return page, ax.ErrInvalid
	}
	if q.Limit == 0 {
		q.Limit = 50
	}
	owners := grantOwners(ax.Grant{Subject: q.Subject, ClientID: q.ClientID, SessionRef: q.SessionRef})
	if len(owners) == 0 {
		if q.Cursor != "" {
			return page, ax.ErrInvalid
		}
		return page, nil
	}
	filter, _ := json.Marshal([]string{q.Issuer, string(q.Subject), string(q.ClientID), string(q.SessionRef)})
	scope := fingerprint(string(filter))
	cursor, err := parseGrantCursor(q.Cursor, scope, owners[0][0] == 'c')
	if err != nil {
		return page, err
	}
	budget := 4 * q.Limit
	if cursor.queue {
		after, scanned, err := r.scanClientQueue(c, q, &page, cursor.after, budget)
		if err != nil {
			return ax.GrantPage{}, err
		}
		budget -= scanned
		if budget == 0 || len(page.Grants) == q.Limit {
			page.Next = "v1." + scope + ".q." + strconv.FormatUint(after, 10)
			return page, nil
		}
	}
	prefix := grantList(owners[0])
	id := cursor.next
	if id == "" {
		if _, err := load(c, r.raw, prefix, &id); err != nil {
			return ax.GrantPage{}, err
		}
	}
	for ; id != ""; budget-- {
		if budget == 0 || len(page.Grants) == q.Limit {
			page.Next = "v1." + scope + ".l." + base64.RawURLEncoding.EncodeToString([]byte(id))
			break
		}
		l, err := lookup[grantLink](c, r.raw, prefix+string(id))
		if errors.Is(err, ax.ErrNotFound) {
			return ax.GrantPage{}, ax.ErrConflict
		}
		if err != nil {
			return ax.GrantPage{}, err
		}
		g, err := r.Grant(c, id)
		if err != nil {
			return ax.GrantPage{}, err
		}
		if q.Match(g) {
			page.Grants = append(page.Grants, g)
		}
		id = l.Next
	}
	return page, nil
}

func fingerprint(v string) string { sum := sha256.Sum256([]byte(v)); return hex.EncodeToString(sum[:]) }
