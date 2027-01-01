package memory

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/kv"
	port "github.com/apus-run/authxly/store"
)

const testIssuer = "https://op.example"

// Check the actual writer, then reconstruct a legacy link only for
// fixtures that represent grants issued before the cutover.
func seedClientGrant(t *testing.T, s *Store, id, session string, expiry time.Time, format string) {
	t.Helper()
	c := t.Context()
	g := ax.Grant{ID: ax.GrantID(id), Subject: "alice", SessionRef: ax.SessionRef(session), ClientID: "web", Issuer: testIssuer, Audience: "api", Scopes: []string{"read"}, GrantType: ax.GrantTypeDeviceCode, CreatedAt: expiry.Add(-time.Hour), ActivatedAt: expiry.Add(-time.Hour), ExpiresAt: expiry}
	if err := s.Update(c, func(tx ax.Tx) error { return tx.CreateGrant(c, g) }); err != nil {
		t.Fatal(err)
	}
	prefix := fmt.Sprintf("owner/%x/", sha256.Sum256([]byte("cweb")))
	q := fmt.Sprintf("index/client/v1/%x", sha256.Sum256([]byte("web")))
	var data []byte
	for _, v := range []string{"", q, id} {
		data = binary.BigEndian.AppendUint64(data, uint64(len(v)))
		data = append(data, v...)
	}
	job := port.Job{Queue: q, ID: fmt.Sprintf("%x", sha256.Sum256(data)), Item: []byte(id)}
	err := (driver{s}).Update(c, "", func(tx kv.Tx) error {
		rows, err := tx.Select(c, kv.Filter{QueueQuery: port.QueueQuery{Queue: q, Limit: 1}, ID: job.ID})
		if err != nil {
			return err
		}
		if len(rows) != 1 || string(rows[0].Item) != id {
			return errors.New("missing new index")
		}
		if _, err := tx.Get(c, prefix+id); !errors.Is(err, ax.ErrNotFound) {
			return errors.New("unexpected legacy link")
		}
		if format == "new" {
			return nil
		}
		if err := tx.Remove(c, q, job.ID); err != nil {
			return err
		}
		switch format {
		case "missing":
			return nil
		case "corrupt":
			job.Item = []byte("another")
			return tx.Push(c, job)
		case "old":
			type link struct{ Prev, Next string }
			var head string
			raw, err := tx.Get(c, prefix)
			if err == nil {
				if err := json.Unmarshal(raw, &head); err != nil {
					return err
				}
				raw, err = tx.Get(c, prefix+head)
				if err != nil {
					return err
				}
				var old link
				if err := json.Unmarshal(raw, &old); err != nil {
					return err
				}
				old.Prev = id
				raw, _ = json.Marshal(old)
				if err := tx.Set(c, prefix+head, raw); err != nil {
					return err
				}
			} else if !errors.Is(err, ax.ErrNotFound) {
				return err
			}
			raw, _ = json.Marshal(link{Next: head})
			if err := tx.Set(c, prefix+id, raw); err != nil {
				return err
			}
			raw, _ = json.Marshal(id)
			return tx.Set(c, prefix, raw)
		}
		return errors.New("unknown fixture")
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestMixedClientIndex(t *testing.T) {
	s := New()
	c := t.Context()
	now := time.Now()
	admin, err := ax.NewAdmin(testIssuer, s)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"a", "b", "c", "d", "e", "f"} {
		session := "other"
		if id == "e" {
			session = "wanted"
		}
		seedClientGrant(t, s, id, session, now.Add(time.Hour), "new")
	}
	for _, id := range []string{"x", "y", "z"} {
		seedClientGrant(t, s, id, "wanted", now.Add(time.Hour), "old")
	}
	check := func(q ax.GrantQuery, ids ...string) string {
		t.Helper()
		page, err := admin.Grants(c, q)
		var got []string
		for _, g := range page.Grants {
			got = append(got, string(g.ID))
		}
		if err != nil || !slices.Equal(got, ids) {
			t.Fatalf("got %v want %v: %v", got, ids, err)
		}
		return page.Next
	}
	q := ax.GrantQuery{ClientID: "web", Limit: 4}
	q.Cursor = check(q, "a", "b", "c", "d")
	if q.Cursor == "" {
		t.Fatal("missing queue cursor")
	}
	q.Cursor = check(q, "e", "f", "z", "y")
	if q.Cursor == "" || check(q, "x") != "" {
		t.Fatal("list continuation")
	}
	scope := fmt.Sprintf("%x", sha256.Sum256([]byte(`["https://op.example","","web",""]`)))
	q.Cursor = scope + "." + base64.RawURLEncoding.EncodeToString([]byte("y"))
	if check(q, "y", "x") != "" {
		t.Fatal("legacy cursor restarted queue")
	}
	for _, bad := range []string{"v2." + scope + ".q.1", "v1." + scope + ".q.0", "v1." + scope + ".q.-1", "v1." + scope + ".l.!", "v1." + scope + ".x.1", scope + "."} {
		q.Cursor = bad
		if _, err := admin.Grants(c, q); !errors.Is(err, ax.ErrInvalid) {
			t.Fatal(bad, err)
		}
	}
	q = ax.GrantQuery{ClientID: "web", SessionRef: "wanted", Limit: 1}
	q.Cursor = check(q)
	if !strings.HasSuffix(q.Cursor, ".q.4") {
		t.Fatal("scan budget", q.Cursor)
	}
	changed := q
	changed.SessionRef = "other"
	if _, err := admin.Grants(c, changed); !errors.Is(err, ax.ErrInvalid) {
		t.Fatal(err)
	}
	q.Cursor = check(q, "e")
	check(q, "z")
	// Subject has higher priority and its list spans both formats.
	check(ax.GrantQuery{ClientID: "web", Subject: "alice", SessionRef: "wanted"}, "z", "y", "x", "e")
	for _, want := range []int{9, 0} {
		q = ax.GrantQuery{ClientID: "web", Limit: 4}
		total := 0
		for {
			page, err := admin.RevokeGrants(c, q, "retire")
			if err != nil {
				t.Fatal(err)
			}
			total += page.Revoked
			if page.Next == "" {
				break
			}
			q.Cursor = page.Next
		}
		if total != want {
			t.Fatal(total)
		}
	}
	if status, err := admin.Outbox().Status(c); err != nil || status.Pending != 9 {
		t.Fatal(status, err)
	}
	if n, err := s.DeleteExpired(c, now.Add(time.Hour), 100); err != nil || n != 9 {
		t.Fatal(n, err)
	}
	if check(ax.GrantQuery{ClientID: "web"}) != "" {
		t.Fatal("orphan index")
	}
}

func TestClientCursorAfterCleanup(t *testing.T) {
	c := t.Context()
	s := New()
	at := time.Now().Add(time.Hour)
	seedClientGrant(t, s, "gone", "s", at, "new")
	seedClientGrant(t, s, "keep", "s", at.Add(time.Hour), "new")
	seedClientGrant(t, s, "survivor", "s", at.Add(time.Hour), "old")
	seedClientGrant(t, s, "expire", "s", at.Add(time.Minute), "old")
	seedClientGrant(t, s, "last", "s", at.Add(time.Hour), "old")
	a, err := ax.NewAdmin(testIssuer, s)
	if err != nil {
		t.Fatal(err)
	}
	q := ax.GrantQuery{ClientID: "web", Limit: 1}
	for _, want := range []ax.GrantID{"gone", "keep", "last"} {
		p, err := a.Grants(c, q)
		if err != nil || len(p.Grants) != 1 || p.Grants[0].ID != want || p.Next == "" {
			t.Fatal(p, err)
		}
		q.Cursor = p.Next
		if want == "gone" {
			if n, err := s.DeleteExpired(c, at, 1); err != nil || n != 1 {
				t.Fatal(n, err)
			}
		}
	}
	if n, err := s.DeleteExpired(c, at.Add(time.Minute), 1); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if _, err := a.Grants(c, q); !errors.Is(err, ax.ErrConflict) {
		t.Fatal(err)
	}
	// Restart with the already delivered IDs. The expired cursor target
	// had a live successor which must still be reachable exactly once.
	seen := map[ax.GrantID]bool{"gone": true, "keep": true, "last": true}
	q.Cursor = ""
	var fresh []ax.GrantID
	for _, want := range []ax.GrantID{"keep", "last", "survivor"} {
		page, err := a.Grants(c, q)
		if err != nil || len(page.Grants) != 1 || page.Grants[0].ID != want {
			t.Fatal(page, err)
		}
		id := page.Grants[0].ID
		if !seen[id] {
			fresh = append(fresh, id)
			seen[id] = true
		}
		q.Cursor = page.Next
	}
	if q.Cursor != "" || !slices.Equal(fresh, []ax.GrantID{"survivor"}) {
		t.Fatal(q.Cursor, fresh)
	}

}

func TestClientIndexFailureRollsBack(t *testing.T) {
	for _, format := range []string{"missing", "corrupt"} {
		s := New()
		c := t.Context()
		now := time.Now()
		seedClientGrant(t, s, "broken", "s", now, format)
		if n, err := s.DeleteExpired(c, now, 1); !errors.Is(err, ax.ErrConflict) || n != 0 {
			t.Fatal(format, n, err)
		}
		if err := s.View(c, func(r ax.Reader) error {
			page, err := r.Grants(c, ax.GrantQuery{Subject: "alice"})
			if err == nil && len(page.Grants) != 1 {
				return errors.New("lost subject link")
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReservedClientQueue(t *testing.T) {
	s := New()
	c := t.Context()
	now := time.Now()
	q := "index/client/v1/" + strings.Repeat("a", 64)
	err := s.Update(c, func(tx ax.Tx) error {
		j := port.Job{Queue: q, ID: "id", Lease: "lease"}
		_, size := tx.QueueSize(c, q)
		_, jobs := tx.Jobs(c, port.QueueQuery{Queue: q, Limit: 1})
		_, claim := tx.Claim(c, port.Claim{Queue: q, Now: now, Lease: time.Minute, Limit: 1})
		for i, err := range []error{size, jobs, claim, tx.Enqueue(c, q, time.Time{}, nil), tx.Ack(c, j, now), tx.Release(c, j, now)} {
			if !errors.Is(err, ax.ErrInvalid) {
				return fmt.Errorf("queue operation %d: %v", i, err)
			}
		}
		for _, name := range []string{"index/", q[:len(q)-1], q + "a", q[:len(q)-1] + "A", q[:len(q)-1] + "g"} {
			if err := tx.Enqueue(c, name, time.Time{}, []byte("work")); err != nil {
				return err
			}
			got, err := tx.Claim(c, port.Claim{Queue: name, Now: now, Lease: time.Minute, Limit: 1})
			if err != nil || len(got) != 1 {
				return fmt.Errorf("claim %s: %v", name, err)
			}
			if err := tx.Ack(c, got[0], now); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

type failingLink struct{ kv.Backend }
type failingLinkTx struct{ kv.Tx }

func (b failingLink) Update(c context.Context, ns string, fn func(kv.Tx) error) error {
	return b.Backend.Update(c, ns, func(tx kv.Tx) error { return fn(failingLinkTx{tx}) })
}

func (tx failingLinkTx) Get(c context.Context, k string) ([]byte, error) {
	if k == fmt.Sprintf("owner/%x/new", sha256.Sum256([]byte("cweb"))) {
		return nil, context.DeadlineExceeded
	}
	return tx.Tx.Get(c, k)
}

func TestClientIndexStorageError(t *testing.T) {
	s := New()
	now := time.Now()
	seedClientGrant(t, s, "new", "s", now, "new")
	wrapped, err := kv.New(failingLink{driver{s}})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := wrapped.DeleteExpired(t.Context(), now, 1); n != 0 || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(n, err)
	}
	if n, err := s.DeleteExpired(t.Context(), now, 1); n != 1 || err != nil {
		t.Fatal(n, err)
	}
}
