package kv

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	ax "github.com/apus-run/authxly"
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

func unlinkGrant(c context.Context, t Tx, g ax.Grant) error {
	for _, owner := range grantOwners(g) {
		prefix := grantList(owner)
		l, err := lookup[grantLink](c, t, prefix+string(g.ID))
		if err != nil {
			return err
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
		return page, nil
	}
	prefix := grantList(owners[0])
	filter, _ := json.Marshal([]string{q.Issuer, string(q.Subject), string(q.ClientID), string(q.SessionRef)})
	scope := fingerprint(string(filter))
	var id ax.GrantID
	if q.Cursor == "" {
		if _, err := load(c, r.raw, prefix, &id); err != nil {
			return page, err
		}
	} else {
		tag, raw, ok := strings.Cut(q.Cursor, ".")
		data, err := base64.RawURLEncoding.DecodeString(raw)
		if err != nil || !ok || tag != scope || len(data) == 0 {
			return page, ax.ErrInvalid
		}
		id = ax.GrantID(data)
	}
	// Bound reads even when a secondary filter is very selective.
	for scanned := 0; id != ""; scanned++ {
		if scanned >= q.Limit*4 || len(page.Grants) == q.Limit {
			page.Next = scope + "." + base64.RawURLEncoding.EncodeToString([]byte(id))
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
