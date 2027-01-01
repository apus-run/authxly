package db

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	galadb "github.com/apus-run/gala/components/db"
	"gorm.io/driver/mysql"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/kv"
	port "github.com/apus-run/authxly/store"
)

func TestQueueCountUnderflow(t *testing.T) {
	s, _ := openSQLiteStore(t, filepath.Join(t.TempDir(), "queue.db"))
	ctx := t.Context()
	err := (driver{s}).Update(ctx, "", func(tx kv.Tx) error {
		if err := tx.Remove(ctx, "events", "missing"); err != nil {
			return err
		}
		n, err := tx.Count(ctx, "events")
		if n != 0 || !errors.Is(err, ax.ErrConflict) {
			t.Fatalf("invalid count: %d err=%v", n, err)
		}
		return err
	})
	if !errors.Is(err, ax.ErrConflict) {
		t.Fatal(err)
	}
}

func TestMySQLLeaseNoChange(t *testing.T) {
	dsn := os.Getenv("AUTHXLY_MYSQL_DSN")
	if dsn == "" {
		t.Skip("requires disposable MySQL")
	}
	p, err := galadb.NewDB(mysql.Open(dsn))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	s, err := New(p, WithTable("lease_"+strings.ToLower(rand.Text())))
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if err = s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	d := driver{s}
	if err := d.Update(ctx, "", func(tx kv.Tx) error { return tx.Push(ctx, port.Job{Queue: "events", ID: "a", Item: []byte("fixture")}) }); err != nil {
		t.Fatal(err)
	}
	calls := 0
	err = d.Update(ctx, "", func(tx kv.Tx) error {
		calls++
		return tx.Lease(ctx, "events", "a", "", time.Time{})
	})
	if err != nil || calls != 1 {
		t.Errorf("unchanged lease: attempts=%d err=%v", calls, err)
	}
	err = d.Update(ctx, "", func(tx kv.Tx) error { return tx.Lease(ctx, "events", "absent", "", time.Time{}) })
	if !errors.Is(err, ax.ErrConflict) {
		t.Fatalf("missing job: %v", err)
	}
}

func TestQueueAfterSignedRange(t *testing.T) {
	s, _ := openSQLiteStore(t, filepath.Join(t.TempDir(), "queue.db"))
	c := t.Context()
	if err := s.View(c, func(r ax.Reader) error {
		jobs, err := r.Jobs(c, port.QueueQuery{Queue: "events", Limit: 1, After: 1 << 63})
		if len(jobs) != 0 {
			t.Fatal(jobs)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
