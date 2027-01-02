package consumer

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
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
		indexCheck(t, ax.UpdateOnce(c, s, "delivery", func(tx ax.Tx) error {
			if err := tx.StateTx().Set(c, "checkpoint", []byte("old")); err != nil {
				return err
			}
			return tx.Enqueue(c, "host", time.Time{}, []byte("event"))
		}))
		return
	}
	if phase == "fixture" || phase == "cleanup" {
		raw, err := p.DB(c).DB()
		indexCheck(t, err)
		indexPartitions(t, s, raw, phase)
		return
	}
	a, err := ax.NewAdmin(indexIssuer, s)
	indexCheck(t, err)
	page, err := a.Grants(c, ax.GrantQuery{ClientID: "web"})
	indexCheck(t, err)
	state, err := ax.Get(c, s, "checkpoint")
	indexCheck(t, err)
	if phase == "before" || phase == "trial" || phase == "live" {
		if string(state) != "old" || len(page.Grants) != 1 || page.Grants[0].ID != "old" {
			t.Fatal("legacy state", page)
		}
	} else if string(state) != "live" || len(page.Grants) < 2 || page.Grants[len(page.Grants)-1].RevokedAt.IsZero() {
		t.Fatal("stale checkpoint or missing revocation", page)
	}
	claim := func(at time.Time) port.Job {
		var jobs []port.Job
		indexCheck(t, s.Update(c, func(tx ax.Tx) error {
			var err error
			jobs, err = tx.Claim(c, port.Claim{Queue: "host", Lease: time.Minute, Limit: 1, Now: at})
			return err
		}))
		if len(jobs) != 1 {
			t.Fatal(jobs)
		}
		return jobs[0]
	}
	switch phase {
	case "before":
		b, err := json.Marshal(claim(now))
		indexCheck(t, err)
		indexCheck(t, os.WriteFile("lease.json", b, 0600))
	case "trial":
		return
	case "live":
		addGrant(t, s, "candidate", "web")
		indexCheck(t, a.RevokeGrant(c, "old"))
		indexCheck(t, s.Update(c, func(tx ax.Tx) error { return tx.StateTx().Set(c, "checkpoint", []byte("live")) }))
	case "rollback":
		if len(page.Grants) != 2 || page.Grants[0].ID != "candidate" {
			t.Fatal(page)
		}
		addGrant(t, s, "rollback", "web")
		at := now.Add(time.Minute)
		fresh := claim(at)
		b, err := os.ReadFile("lease.json")
		indexCheck(t, err)
		var old port.Job
		indexCheck(t, json.Unmarshal(b, &old))
		if fresh.ID != old.ID || fresh.Lease == old.Lease {
			t.Fatal("invalid handoff")
		}
		if err := s.Update(c, func(tx ax.Tx) error { return tx.Ack(c, old, at) }); !errors.Is(err, ax.ErrConflict) {
			t.Fatal("stale lease", err)
		}
		indexCheck(t, s.Update(c, func(tx ax.Tx) error { return tx.Ack(c, fresh, at) }))
	case "resume":
		if len(page.Grants) != 3 || page.Grants[0].ID != "rollback" {
			t.Fatal(page)
		}
		indexCheck(t, ax.UpdateOnce(c, s, "delivery", func(ax.Tx) error { return errors.New("repeated business effect") }))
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
		ns, aad   string
		encrypted bool
	}{
		{s, "", "", false},
		{kv.Namespace(kv.Namespace(s, "a"), "租"), "1:a:3:租:", "", false},
		{kv.Namespace(protect(s), "b"), "1:b:", "1:b:", true},
		{protect(kv.Namespace(s, "c")), "1:c:", "", true},
		{kv.Namespace(protect(kv.Namespace(s, "d")), "e"), "1:d:1:e:", "1:e:", true},
	}
	q := fmt.Sprintf("index/client/v1/%x", sha256.Sum256([]byte("shared")))
	for i, test := range cases {
		if phase == "fixture" {
			addGrant(t, test.store, "same", "shared")
			installJob(t, raw, test.ns, test.aad, q, key, test.encrypted)
			continue
		}
		admin, err := ax.NewAdmin(indexIssuer, test.store)
		indexCheck(t, err)
		page, err := admin.Grants(c, ax.GrantQuery{ClientID: "shared"})
		indexCheck(t, err)
		if len(page.Grants) != 1 || page.Grants[0].ID != "same" {
			t.Fatal(test.ns, page)
		}
		// After a future writer hands the partition back, a v1.0.2
		// write must create a list link and leave the queue untouched.
		addGrant(t, test.store, "after", "shared")
		page, err = admin.Grants(c, ax.GrantQuery{ClientID: "shared"})
		indexCheck(t, err)
		if len(page.Grants) != 2 || page.Grants[0].ID != "same" || page.Grants[1].ID != "after" {
			t.Fatal("mixed index", test.ns, page)
		}
		n, err := test.store.DeleteExpired(c, indexExpiry, 100)
		indexCheck(t, err)
		want := 2
		if test.ns == "" {
			want += 3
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

// Test-only v1.1.0 record. v1.0.2 production writes must stay on the list.
func installJob(t *testing.T, raw *sql.DB, ns, aad, q string, key []byte, encrypted bool) {
	var data []byte
	for _, v := range []string{ns, q, "same"} {
		data = binary.BigEndian.AppendUint64(data, uint64(len(v)))
		data = append(data, v...)
	}
	id := fmt.Sprintf("%x", sha256.Sum256(data))
	item := []byte("same")
	if encrypted {
		block, err := aes.NewCipher(key)
		indexCheck(t, err)
		aead, err := cipher.NewGCM(block)
		indexCheck(t, err)
		nonce := make([]byte, aead.NonceSize())
		rand.Read(nonce)
		label := fmt.Sprintf("job/%d:%s%d:%s/%s", len(aad), aad, len(q), q, id)
		item = aead.Seal(append([]byte("v1:"), nonce...), nonce, item, []byte(label))
	}
	tx, err := raw.Begin()
	indexCheck(t, err)
	defer tx.Rollback()
	prefix := fmt.Sprintf("owner/%x/", sha256.Sum256([]byte("cshared")))
	res, err := tx.Exec("DELETE FROM authxly_kv WHERE ns=? AND k IN (?,?)", ns, prefix, prefix+"same")
	indexCheck(t, err)
	n, err := res.RowsAffected()
	indexCheck(t, err)
	if n != 2 {
		t.Fatalf("expected legacy head and link in %q, got %d", ns, n)
	}
	_, err = tx.Exec("INSERT INTO authxly_kv_order(ns,q,tail) VALUES(?,?,1)", ns, q)
	indexCheck(t, err)
	const unset = -1 << 63
	_, err = tx.Exec("INSERT INTO authxly_kv_jobs(ns,q,seq,id,v,ready,owner,lease_until) VALUES(?,?,1,?,?,?,'',?)", ns, q, id, item, unset, unset)
	indexCheck(t, err)
	indexCheck(t, tx.Commit())
}
