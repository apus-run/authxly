package db

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	galadb "github.com/apus-run/gala/components/db"
	"gorm.io/driver/sqlite"
)

func openSQLiteStore(t *testing.T, path string, opts ...Option) (*Store, galadb.Provider) {
	t.Helper()
	p, err := galadb.NewDB(sqlite.Open(path))
	if err != nil {
		t.Fatalf("open sqlite provider: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	s := New(p, opts...)
	if err := s.Migrate(t.Context()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return s, p
}

func runContract(t *testing.T, raw ax.Store) {
	t.Helper()
	ctx := t.Context()
	a := ax.Namespace(raw, "ns-a")
	b := ax.Namespace(raw, "ns-b")

	if _, err := a.Get(ctx, "missing"); !errors.Is(err, ax.ErrNotFound) {
		t.Fatalf("missing err = %v, want ErrNotFound", err)
	}
	if err := a.Delete(ctx, "missing"); err != nil {
		t.Fatalf("delete missing: %v", err)
	}

	val := []byte("abc")
	if err := a.Set(ctx, "x", val); err != nil {
		t.Fatalf("set: %v", err)
	}
	val[0] = 'z'
	got, err := a.Get(ctx, "x")
	if err != nil || string(got) != "abc" {
		t.Fatalf("write alias: got=%q err=%v", got, err)
	}
	got[0] = 'q'

	tx, err := a.BeginTx(ctx)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	if v, err := tx.Get(ctx, "x"); err != nil || string(v) != "abc" {
		t.Fatalf("read alias: got=%q err=%v", v, err)
	}
	if err := tx.Delete(ctx, "x"); err != nil {
		t.Fatalf("tx delete: %v", err)
	}
	if err := tx.Set(ctx, "y", []byte("ok")); err != nil {
		t.Fatalf("tx set: %v", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if tx.Commit() == nil {
		t.Fatal("commit after rollback must fail")
	}
	if _, err := a.Get(ctx, "y"); !errors.Is(err, ax.ErrNotFound) {
		t.Fatalf("rollback leaked y: %v", err)
	}
	if v, err := a.Get(ctx, "x"); err != nil || string(v) != "abc" {
		t.Fatalf("rollback lost x: %q %v", v, err)
	}

	if err := ax.Update(ctx, a, func(tx ax.Tx) error {
		if err := tx.Set(ctx, "x", []byte("new")); err != nil {
			return err
		}
		v, err := tx.Get(ctx, "x")
		if err != nil || string(v) != "new" {
			return errors.New("read own write failed")
		}
		return nil
	}); err != nil {
		t.Fatalf("update: %v", err)
	}
	if _, err := b.Get(ctx, "x"); !errors.Is(err, ax.ErrNotFound) {
		t.Fatalf("namespace leak: %v", err)
	}

	cctx, cancel := context.WithCancel(ctx)
	tx, err = a.BeginTx(cctx)
	if err != nil {
		t.Fatalf("begin cancel tx: %v", err)
	}
	if err := tx.Set(cctx, "aborted", []byte("val")); err != nil {
		t.Fatalf("set aborted: %v", err)
	}
	cancel()
	if tx.Commit() == nil {
		t.Fatal("canceled tx must not commit")
	}
	if _, err := a.Get(ctx, "aborted"); !errors.Is(err, ax.ErrNotFound) {
		t.Fatalf("aborted committed: %v", err)
	}

	// Concurrent 8-way approval & publish race must yield exactly 1 winner.
	l := ax.Ledger{Store: a}
	if err := l.Begin(ctx, "p1", "ref", "csrf", "q", time.Now()); err != nil {
		t.Fatalf("ledger begin: %v", err)
	}
	race := func(fn func() (bool, error)) {
		var wg sync.WaitGroup
		var winners atomic.Int32
		for range 8 {
			wg.Go(func() {
				ok, err := fn()
				if err != nil {
					t.Errorf("race err: %v", err)
				}
				if ok {
					winners.Add(1)
				}
			})
		}
		wg.Wait()
		if winners.Load() != 1 {
			t.Fatalf("winners = %d, want 1", winners.Load())
		}
	}
	race(func() (bool, error) { return l.Approve(ctx, "code1", "ref", []byte("snap"), "p1") })
	race(func() (bool, error) { return l.Publish(ctx, "code1", "ref", "tok1") })
}

func TestSQLiteContract(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authxly.sqlite") + "?_journal_mode=WAL&_busy_timeout=5000"
	s, p := openSQLiteStore(t, path)

	runContract(t, s)

	if err := s.Set(t.Context(), "persist", []byte("yes")); err != nil {
		t.Fatalf("set persist: %v", err)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("close provider: %v", err)
	}

	reopened, _ := openSQLiteStore(t, path)
	got, err := reopened.Get(t.Context(), "persist")
	if err != nil || string(got) != "yes" {
		t.Fatalf("reopen get = %q, %v", got, err)
	}
}

func TestCustomTableAndView(t *testing.T) {
	path := filepath.Join(t.TempDir(), "view.sqlite") + "?_journal_mode=WAL&_busy_timeout=5000"
	s, _ := openSQLiteStore(t, path, WithTable("custom_oauth_kv"))
	if err := s.Set(t.Context(), "k1", []byte("v1")); err != nil {
		t.Fatalf("set: %v", err)
	}
	err := s.View(t.Context(), func(get func(context.Context, string) ([]byte, error)) error {
		v, err := get(t.Context(), "k1")
		if err != nil {
			return err
		}
		if string(v) != "v1" {
			t.Fatalf("got %q, want v1", v)
		}
		_, err = get(t.Context(), "missing")
		if !errors.Is(err, ax.ErrNotFound) {
			t.Fatalf("missing err = %v, want ErrNotFound", err)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("view: %v", err)
	}
}

func TestRejectInvalidConfig(t *testing.T) {
	t.Run("nil provider", func(t *testing.T) {
		defer func() {
			if recover() == nil {
				t.Fatal("expected panic on nil provider")
			}
		}()
		New(nil)
	})

	p, err := galadb.NewDB(sqlite.Open(filepath.Join(t.TempDir(), "bad.sqlite")))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })

	for _, bad := range []string{"", "1abc", "authxly;drop table x", "a-b", "a$b"} {
		t.Run("table_"+bad, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatalf("expected panic for invalid table %q", bad)
				}
			}()
			New(p, WithTable(bad))
		})
	}
}

func TestSQLiteBeginTxRespectsContextCancel(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cancel.sqlite") + "?_journal_mode=WAL&_busy_timeout=5000"
	s, _ := openSQLiteStore(t, path)

	tx1, err := s.BeginTx(t.Context())
	if err != nil {
		t.Fatalf("tx1 begin: %v", err)
	}
	defer func() { _ = tx1.Rollback() }()

	cctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()

	if _, err := s.BeginTx(cctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("BeginTx err = %v, want context.DeadlineExceeded", err)
	}
}
