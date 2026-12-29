package rdb

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	ax "github.com/apus-run/authxly"
	galardb "github.com/apus-run/gala/components/rdb"
)

func openMiniRedisStore(t *testing.T, opts ...Option) (*Store, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	p, err := galardb.New(&galardb.Options{Addr: mr.Addr()})
	if err != nil {
		t.Fatalf("open rdb provider: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return New(p, opts...), mr
}

func TestRedisContract(t *testing.T) {
	raw, _ := openMiniRedisStore(t)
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
	// Read-your-writes inside uncommitted tx.
	if _, err := tx.Get(ctx, "x"); !errors.Is(err, ax.ErrNotFound) {
		t.Fatalf("tx deleted x should not be visible: %v", err)
	}
	if v, err := tx.Get(ctx, "y"); err != nil || string(v) != "ok" {
		t.Fatalf("tx read own write y: %q %v", v, err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if !errors.Is(tx.Commit(), ErrTxClosed) {
		t.Fatal("commit after rollback must fail with ErrTxClosed")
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

func TestCommitFailsWhenLeaseLost(t *testing.T) {
	s, mr := openMiniRedisStore(t, WithLockTTL(100*time.Millisecond))
	tx, err := s.BeginTx(t.Context())
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if err := tx.Set(t.Context(), "k", []byte("v")); err != nil {
		t.Fatalf("set: %v", err)
	}
	mr.FastForward(200 * time.Millisecond)
	if err := tx.Commit(); !errors.Is(err, ErrLockLost) {
		t.Fatalf("commit err = %v, want ErrLockLost", err)
	}
	if _, err := s.Get(t.Context(), "k"); !errors.Is(err, ax.ErrNotFound) {
		t.Fatalf("dirty write occurred after lease loss: %v", err)
	}
}

func TestViewLockFreeRead(t *testing.T) {
	s, _ := openMiniRedisStore(t, WithPrefix("custom"))
	if err := s.Set(t.Context(), "k1", []byte("v1")); err != nil {
		t.Fatalf("set: %v", err)
	}
	// Hold an open write tx while View reads concurrently.
	tx, err := s.BeginTx(t.Context())
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback()

	err = s.View(t.Context(), func(get func(context.Context, string) ([]byte, error)) error {
		v, err := get(t.Context(), "k1")
		if err != nil || string(v) != "v1" {
			t.Fatalf("view got %q, %v", v, err)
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

	mr := miniredis.RunT(t)
	p, err := galardb.New(&galardb.Options{Addr: mr.Addr()})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })

	for _, bad := range []string{"", "{bad}", "a b"} {
		t.Run("prefix_"+bad, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatalf("expected panic for invalid prefix %q", bad)
				}
			}()
			New(p, WithPrefix(bad))
		})
	}
}
