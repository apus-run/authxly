package consumer

import (
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/db"
	"github.com/apus-run/authxly/storage/kv"
	port "github.com/apus-run/authxly/store"
	galadb "github.com/apus-run/gala/components/db"
	"gorm.io/driver/sqlite"
)

const indexIssuer = "https://op.example"

var indexExpiry = time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC)

func indexCheck(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func addGrant(t *testing.T, s ax.Store, id, client string) {
	t.Helper()
	c := t.Context()
	at := indexExpiry.Add(-time.Hour)
	indexCheck(t, s.Update(c, func(tx ax.Tx) error {
		return tx.CreateGrant(c, ax.Grant{ID: ax.GrantID(id), ClientID: ax.ClientID(client), Subject: "alice", SessionRef: "ref", Issuer: indexIssuer, Audience: "api", Scopes: []string{"read"}, GrantType: ax.GrantTypeDeviceCode, CreatedAt: at, ActivatedAt: at, ExpiresAt: indexExpiry})
	}))
}

// Each phase runs in a separate executable with its own module graph.
func TestIndexCutover(t *testing.T) {
	phase := os.Getenv("AX_INDEX_PHASE")
	if phase == "" {
		t.Skip("use check_consumer.py --index-migration")
	}
	c := t.Context()
	p, err := galadb.NewDB(sqlite.Open("handoff.db"))
	indexCheck(t, err)
	defer p.Close()
	s, err := db.New(p)
	indexCheck(t, err)
	now := time.Unix(1800000000, 0)
	if phase == "seed" {
		indexCheck(t, s.Migrate(c))
		addGrant(t, s, "old", "web")
		indexCheck(t, ax.Checkpoint(c, s, "", "old"))
		indexCheck(t, ax.UpdateOnce(c, s, "delivery", func(tx ax.Tx) error {
			return tx.Enqueue(c, "host", time.Time{}, []byte("event"))
		}))
		return
	}
	switch phase {
	case "append", "mixed", "reopen", "cleanup", "empty":
		checkIndexHandoff(t, s, phase, now)
		raw, err := p.DB(c).DB()
		indexCheck(t, err)
		indexPartitions(t, s, raw, phase)
		return
	}
	a, err := ax.NewAdmin(indexIssuer, s)
	indexCheck(t, err)
	page, err := a.Grants(c, ax.GrantQuery{ClientID: "web"})
	indexCheck(t, err)
	switch phase {
	case "before", "patch-rollback", "patch-resume", "trial", "live":
		expected := "patch"
		if phase == "before" {
			expected = "old"
		}
		indexCheck(t, ax.Ready(c, s, expected))
		if len(page.Grants) != 1 || page.Grants[0].ID != "old" {
			t.Fatal("legacy state", page)
		}
	default:
		checkCheckpoint(t, s, "patch", "live")
		if len(page.Grants) < 2 || page.Grants[len(page.Grants)-1].RevokedAt.IsZero() {
			t.Fatal("missing revocation", page)
		}
	}
	switch phase {
	case "before":
		saveLease(t, s, now)
		indexCheck(t, ax.Checkpoint(c, s, "old", "patch"))
	case "patch-rollback", "patch-resume":
		checkCheckpoint(t, s, "old", "patch")
		checkLiveLease(t, s, now)
		checkReceipt(t, s)
	case "trial":
		return
	case "live":
		addGrant(t, s, "candidate", "web")
		indexCheck(t, a.RevokeGrant(c, "old"))
		indexCheck(t, ax.Checkpoint(c, s, "patch", "live"))
	case "rollback":
		if len(page.Grants) != 2 || page.Grants[0].ID != "candidate" {
			t.Fatal(page)
		}
		addGrant(t, s, "rollback", "web")
		replaceLease(t, s, now.Add(time.Minute))
	case "resume":
		if len(page.Grants) != 3 || page.Grants[0].ID != "rollback" {
			t.Fatal(page)
		}
		checkReceipt(t, s)
		indexCheck(t, s.View(c, func(r ax.Reader) error {
			n, err := r.QueueSize(c, "host")
			if err == nil && n != 0 {
				return errors.New("ack lost")
			}
			return err
		}))
	default:
		t.Fatal(phase)
	}
}

func checkCheckpoint(t *testing.T, s ax.Store, stale, current string) {
	c := t.Context()
	indexCheck(t, ax.Ready(c, s, current))
	if err := ax.Ready(c, s, stale); !errors.Is(err, ax.ErrConflict) {
		t.Fatal("accepted stale checkpoint", err)
	}
	if err := ax.Checkpoint(c, s, stale, "invalid"); !errors.Is(err, ax.ErrConflict) {
		t.Fatal("advanced stale checkpoint", err)
	}
}

func checkReceipt(t *testing.T, s ax.Store) {
	indexCheck(t, ax.UpdateOnce(t.Context(), s, "delivery", func(ax.Tx) error { return errors.New("repeated business effect") }))
}

func claimHost(t *testing.T, s ax.Store, at time.Time) []port.Job {
	c := t.Context()
	var jobs []port.Job
	indexCheck(t, s.Update(c, func(tx ax.Tx) error {
		var err error
		jobs, err = tx.Claim(c, port.Claim{Queue: "host", Lease: time.Minute, Limit: 1, Now: at})
		return err
	}))
	return jobs
}

func saveLease(t *testing.T, s ax.Store, now time.Time) {
	jobs := claimHost(t, s, now)
	if len(jobs) != 1 {
		t.Fatal(jobs)
	}
	b, err := json.Marshal(jobs[0])
	indexCheck(t, err)
	indexCheck(t, os.WriteFile("lease.json", b, 0600))
}

func checkLiveLease(t *testing.T, s ax.Store, now time.Time) {
	if len(claimHost(t, s, now.Add(time.Second))) != 0 {
		t.Fatal("live lease was lost")
	}
}

func replaceLease(t *testing.T, s ax.Store, at time.Time) {
	c := t.Context()
	b, err := os.ReadFile("lease.json")
	indexCheck(t, err)
	var old port.Job
	indexCheck(t, json.Unmarshal(b, &old))
	jobs := claimHost(t, s, at)
	if len(jobs) != 1 || jobs[0].ID != old.ID || jobs[0].Lease == old.Lease {
		t.Fatal("invalid handoff", jobs)
	}
	if err := s.Update(c, func(tx ax.Tx) error { return tx.Ack(c, old, at) }); !errors.Is(err, ax.ErrConflict) {
		t.Fatal("stale lease", err)
	}
	indexCheck(t, s.Update(c, func(tx ax.Tx) error { return tx.Ack(c, jobs[0], at) }))
}

// Carry the live lease, queue cursor and revocation across the actual
// v1.1.0 -> v1.0.2 rollback, then resume the list on the new host.
func checkIndexHandoff(t *testing.T, s ax.Store, phase string, now time.Time) {
	c := t.Context()
	a, err := ax.NewAdmin(indexIssuer, s)
	indexCheck(t, err)
	checkReceipt(t, s)
	if phase == "append" {
		indexCheck(t, ax.Checkpoint(c, s, "live", "indexed"))
		addGrant(t, s, "queue1", "web")
		addGrant(t, s, "queue2", "web")
		indexCheck(t, a.RevokeGrant(c, "queue1"))
		indexCheck(t, s.Update(c, func(tx ax.Tx) error { return tx.Enqueue(c, "host", time.Time{}, []byte("indexed")) }))
		saveLease(t, s, now)
	}
	checkCheckpoint(t, s, "live", "indexed")
	if phase == "empty" {
		return
	}
	first, err := a.Grants(c, ax.GrantQuery{ClientID: "web", Limit: 1})
	indexCheck(t, err)
	if len(first.Grants) != 1 || first.Grants[0].ID != "queue1" || first.Grants[0].RevokedAt.IsZero() || first.Next == "" {
		t.Fatal("lost revocation or cursor", first)
	}
	if phase == "append" {
		indexCheck(t, os.WriteFile("queue.cursor", []byte(first.Next), 0600))
		return
	}
	next := func(file string, want ax.GrantID) string {
		cursor, err := os.ReadFile(file)
		indexCheck(t, err)
		page, err := a.Grants(c, ax.GrantQuery{ClientID: "web", Limit: 1, Cursor: string(cursor)})
		indexCheck(t, err)
		if len(page.Grants) != 1 || page.Grants[0].ID != want || page.Next == "" {
			t.Fatal(file, page)
		}
		return page.Next
	}
	if phase == "mixed" {
		checkLiveLease(t, s, now)
		cursor := next("queue.cursor", "queue2")
		indexCheck(t, os.WriteFile("boundary.cursor", []byte(cursor), 0600))
		replaceLease(t, s, now.Add(time.Minute))
		return
	}
	next("boundary.cursor", "rollback")
	if len(claimHost(t, s, now.Add(2*time.Minute))) != 0 {
		t.Fatal("ack lost after rollback")
	}
}

func indexPartitions(t *testing.T, s *db.Store, raw *sql.DB, phase string) {
	c := t.Context()
	key := make([]byte, 32)
	protect := func(source kv.Source) *kv.Store {
		secured, err := kv.Protect(source, key)
		indexCheck(t, err)
		return secured
	}
	// AAD uses the namespace visible at Protect. Job identity always uses
	// the full namespace, including prefixes inside the encryption layer.
	cases := []struct {
		store     ax.Store
		ns        string
		encrypted bool
	}{
		{s, "", false},
		{kv.Namespace(kv.Namespace(s, "a"), "租"), "1:a:3:租:", false},
		{kv.Namespace(protect(s), "b"), "1:b:", true},
		{protect(kv.Namespace(s, "c")), "1:c:", true},
		{kv.Namespace(protect(kv.Namespace(s, "d")), "e"), "1:d:1:e:", true},
	}
	q := fmt.Sprintf("index/client/v1/%x", sha256.Sum256([]byte("shared")))
	for i, test := range cases {
		admin, err := ax.NewAdmin(indexIssuer, test.store)
		indexCheck(t, err)
		if phase == "append" {
			indexCheck(t, admin.Outbox().SetEventRecording(c, false))
			addGrant(t, test.store, "same", "shared")
			var data []byte
			for _, v := range []string{test.ns, q, "same"} {
				data = binary.BigEndian.AppendUint64(data, uint64(len(v)))
				data = append(data, v...)
			}
			expected := fmt.Sprintf("%x", sha256.Sum256(data))
			var id string
			var item []byte
			indexCheck(t, raw.QueryRow("SELECT id,v FROM authxly_kv_jobs WHERE ns=? AND q=?", test.ns, q).Scan(&id, &item))
			if id != expected || (string(item) == "same") == test.encrypted {
				t.Fatal("invalid index job", test.ns, id)
			}
			continue
		}
		page, err := admin.Grants(c, ax.GrantQuery{ClientID: "shared"})
		indexCheck(t, err)
		if phase == "empty" {
			if len(page.Grants) != 0 || page.Next != "" {
				t.Fatal("orphan grants", page)
			}
			continue
		}
		if phase == "mixed" {
			if len(page.Grants) != 1 || page.Grants[0].ID != "same" {
				t.Fatal(test.ns, page)
			}
			addGrant(t, test.store, "after", "shared")
		}
		page, err = admin.Grants(c, ax.GrantQuery{ClientID: "shared"})
		indexCheck(t, err)
		if len(page.Grants) != 2 || page.Grants[0].ID != "same" || page.Grants[1].ID != "after" {
			t.Fatal("mixed index", test.ns, page)
		}
		if phase != "cleanup" {
			continue
		}
		n, err := test.store.DeleteExpired(c, indexExpiry, 100)
		indexCheck(t, err)
		want := 2
		if test.ns == "" {
			want += 5
		}
		if n != want {
			t.Fatal(test.ns, n)
		}
		var left int
		indexCheck(t, raw.QueryRow("SELECT count(*) FROM authxly_kv_jobs WHERE q=?", q).Scan(&left))
		if left != len(cases)-i-1 {
			t.Fatal("wrong partition removed", left)
		}
	}
}
