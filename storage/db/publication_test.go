package db

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/kv"
	"gorm.io/gorm"
)

// Pause the first commit after its read transaction has ended. The second
// callback must run freely, but a cancelled waiter must never enter SQL publication.
func TestSQLitePublicationCancellation(t *testing.T) {
	s, p := openSQLiteStore(t, filepath.Join(t.TempDir(), "commit.db")+"?_journal_mode=WAL&_busy_timeout=5000")
	ctx := t.Context()
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	var attempts atomic.Int32
	err := p.DB(ctx).Callback().Raw().Before("gorm:raw").Register("test:pause", func(db *gorm.DB) {
		if strings.Contains(db.Statement.SQL.String(), "SET v=v WHERE 0") && attempts.Add(1) == 1 {
			close(started)
			<-release
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	write := func(ctx context.Context, key string, ready func()) error {
		return s.Update(ctx, func(tx ax.Tx) error {
			if ready != nil {
				ready()
			}
			return tx.StateTx().Set(ctx, key, []byte(key))
		})
	}
	done := make(chan error, 1)
	go func() { done <- write(ctx, "first", nil) }()
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("unexpected early result: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("first publication did not start")
	}
	wait, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	ran := false
	err = write(wait, "second", func() { ran = true })
	unblock()
	if first := <-done; first != nil {
		t.Fatal(first)
	}
	if !ran || !errors.Is(err, context.DeadlineExceeded) || attempts.Load() != 1 {
		t.Fatalf("ran=%v attempts=%d err=%v", ran, attempts.Load(), err)
	}
	if _, err = ax.Get(ctx, s, "second"); !errors.Is(err, ax.ErrNotFound) {
		t.Fatal("cancelled write visible", err)
	}
	if err = write(ctx, "third", nil); err != nil {
		t.Fatal(err)
	}
}

func TestReadSetReusesDetachedValues(t *testing.T) {
	s, p := openSQLiteStore(t, filepath.Join(t.TempDir(), "snapshot.db"))
	ctx := t.Context()
	d := driver{s}
	if err := d.Update(ctx, "ns", func(t kv.Tx) error { return t.Set(ctx, "present", []byte("value")) }); err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	if err := p.DB(ctx).Callback().Row().Before("gorm:row").Register("test:select", func(db *gorm.DB) {
		if strings.HasPrefix(db.Statement.SQL.String(), "SELECT v FROM ") {
			hits.Add(1)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.Update(ctx, "ns", func(tx kv.Tx) error {
		for range 2 {
			b, err := tx.Get(ctx, "present")
			if err != nil || !bytes.Equal(b, []byte("value")) {
				return errors.New("aliased value")
			}
			b[0] = 'x'
			if _, err := tx.Get(ctx, "missing"); !errors.Is(err, ax.ErrNotFound) {
				return errors.New("missing record visible")
			}
		}
		if err := tx.Set(ctx, "missing", []byte{}); err != nil {
			return err
		}
		b, err := tx.Get(ctx, "missing")
		if err != nil || b == nil || len(b) != 0 {
			return errors.New("empty record confused with absence")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("point queries %d, want one per present or missing key", got)
	}
}

type uncomparableContext struct {
	context.Context
	data []byte
}

func TestQueryRespectsOperationContext(t *testing.T) {
	s, p := openSQLiteStore(t, filepath.Join(t.TempDir(), "context.db"))
	type key struct{}
	child := uncomparableContext{Context: context.WithValue(t.Context(), key{}, "inner")}
	var seen atomic.Bool
	if err := p.DB(t.Context()).Callback().Row().Before("gorm:row").Register("test:ctx", func(db *gorm.DB) {
		if db.Statement.Context.Value(key{}) == "inner" {
			seen.Store(true)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(t.Context(), func(tx ax.Tx) error {
		_, err := tx.State().Get(child, "missing")
		if !errors.Is(err, ax.ErrNotFound) {
			return errors.New("expected missing key")
		}
		cancelled, cancel := context.WithCancel(child)
		cancel()
		_, err = tx.State().Get(cancelled, "missing")
		if !errors.Is(err, context.Canceled) {
			return errors.New("ignored cancellation on cache hit")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !seen.Load() {
		t.Fatal("operation context not forwarded to SQL driver")
	}
}

// Observe the instant Rollback starts, not just the eventual state after
// Update returns. A failed validation must keep its place until SQL unlocks.
type rollbackProbe struct {
	gorm.ConnPool
	gorm.TxCommitter
	before func()
}

func (p *rollbackProbe) Rollback() error {
	p.before()
	return p.TxCommitter.Rollback()
}

func TestSQLitePublicationRollback(t *testing.T) {
	s, _ := openSQLiteStore(t, filepath.Join(t.TempDir(), "rollback.db"))
	ctx := t.Context()
	failure := errors.New("stop after validation")
	rolledBack := false
	err := driver{s}.Update(ctx, "ns", func(v kv.Tx) error {
		tx := v.(*tx)
		tx.checks = append(tx.checks, func(context.Context) error {
			conn := tx.raw.Statement.ConnPool
			tx.raw.Statement.ConnPool = &rollbackProbe{conn, conn.(gorm.TxCommitter), func() {
				rolledBack = true
				if len(s.sqliteWriter) != 1 {
					t.Error("publication released before SQL rollback")
				}
			}}
			return failure
		})
		return tx.Set(ctx, "key", []byte("discard"))
	})
	if !errors.Is(err, failure) || !rolledBack || len(s.sqliteWriter) != 0 {
		t.Fatalf("rollback=%t, error=%v", rolledBack, err)
	}
}
