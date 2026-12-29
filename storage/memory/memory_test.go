package memory

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
)

func TestContract(t *testing.T) {
	ctx := t.Context()
	raw := New()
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

func TestReadSnapshotDoesNotBlockOnOpenWriteTx(t *testing.T) {
	ctx := t.Context()
	scoped := ax.Namespace(New(), "tenant-a")
	l := ax.Ledger{Store: scoped}

	if err := l.Begin(ctx, "p1", "ref", "proof", "q", time.Now()); err != nil {
		t.Fatal(err)
	}
	if ok, err := l.Approve(ctx, "c1", "ref", []byte("payload"), "p1"); err != nil || !ok {
		t.Fatalf("approve failed: ok=%v err=%v", ok, err)
	}
	if ok, err := l.Publish(ctx, "c1", "ref", "tok1"); err != nil || !ok {
		t.Fatalf("publish failed: ok=%v err=%v", ok, err)
	}

	tx, err := scoped.BeginTx(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	readCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			ref, payload, exp, err := l.InspectToken(readCtx, "tok1")
			if err != nil || ref != "ref" || string(payload) != "payload" || exp.IsZero() {
				t.Errorf("unexpected InspectToken: ref=%q payload=%q exp=%v err=%v", ref, payload, exp, err)
			}
		})
	}
	wg.Wait()
}
