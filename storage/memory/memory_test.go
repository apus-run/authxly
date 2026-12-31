package memory

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/internal/storebench"
	"github.com/apus-run/authxly/storage/kv"
	"github.com/apus-run/authxly/storetest"
)

func TestContract(t *testing.T) {
	storetest.Run(t, func() ax.Store { return New() })
	t.Run("protected", func(t *testing.T) {
		s, err := kv.Protect(kv.Namespace(New(), "tenant"), make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		storetest.Run(t, func() ax.Store { return kv.Namespace(s, rand.Text()) })
	})
}

func TestReadSnapshotDoesNotBlockOnOpenWriteTx(t *testing.T) {
	ctx := t.Context()
	scoped := kv.Namespace(New(), "tenant-a")
	l := ledger.Ledger{Store: scoped}

	if err := l.Begin(ctx, "p1", "ref", "proof", "q", time.Now()); err != nil {
		t.Fatal(err)
	}
	if ok, err := l.Approve(ctx, "c1", "ref", []byte("payload"), "p1"); err != nil || !ok {
		t.Fatalf("approve failed: ok=%v err=%v", ok, err)
	}
	if ok, err := l.Publish(ctx, "c1", "ref", "tok1"); err != nil || !ok {
		t.Fatalf("publish failed: ok=%v err=%v", ok, err)
	}

	readCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	err := scoped.Update(ctx, func(tx ax.Tx) error {
		if err := tx.RevokeToken(ctx, "tok1", time.Now()); err != nil {
			return err
		}
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				tok, err := l.InspectAccessToken(readCtx, "tok1")
				if err != nil {
					t.Error(err)
					return
				}
				ref, exp := tok.SessionRef, tok.Expires
				_, payload, err := l.CodeGrant(readCtx, string(tok.ID))
				if err != nil || ref != "ref" || string(payload) != "payload" || exp.IsZero() {
					t.Errorf("unexpected access token: ref=%q payload=%q exp=%v err=%v", ref, payload, exp, err)
				}
			})
		}
		wg.Wait()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func BenchmarkStore(b *testing.B) {
	storebench.Run(b, New())
}

// Force the first cleanup attempt to roll back, then let another worker win.
type retryCleanup struct {
	kv.Backend
	between func() error
}

func (b retryCleanup) Update(ctx context.Context, ns string, fn func(kv.Tx) error) error {
	abort := errors.New("discard attempt")
	err := b.Backend.Update(ctx, ns, func(tx kv.Tx) error {
		if err := fn(tx); err != nil {
			return err
		}
		return abort
	})
	if err != abort {
		return err
	}
	if err := b.between(); err != nil {
		return err
	}
	return b.Backend.Update(ctx, ns, fn)
}

func TestCleanupRetryCountsOnlyCommittedRemoval(t *testing.T) {
	ctx := t.Context()
	s := New()
	now := time.Now()
	l := ledger.Ledger{Store: s}
	if err := l.Begin(ctx, "expired", "sid", "proof", "q", now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	other, err := kv.New(retryCleanup{driver{s}, func() error {
		n, err := s.DeleteExpired(ctx, now, 1)
		if err != nil || n != 1 {
			t.Fatalf("competing cleanup = %d, %v", n, err)
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := other.DeleteExpired(ctx, now, 1); err != nil || n != 0 {
		t.Fatalf("counted a discarded attempt = %d, %v", n, err)
	}
}

type countedBackend struct {
	kv.Backend
	reads map[string]int
}

func (b countedBackend) Update(ctx context.Context, ns string, fn func(kv.Tx) error) error {
	return b.Backend.Update(ctx, ns, func(tx kv.Tx) error { return fn(countedTx{tx, b.reads}) })
}

type countedTx struct {
	kv.Tx
	reads map[string]int
}

func (tx countedTx) Get(ctx context.Context, k string) ([]byte, error) {
	tx.reads[k]++
	return tx.Tx.Get(ctx, k)
}

func TestRedemptionReadsEachOwnerOnce(t *testing.T) {
	ctx := t.Context()
	reads := map[string]int{}
	store, err := kv.New(countedBackend{driver{New()}, reads})
	if err != nil {
		t.Fatal(err)
	}
	l := ledger.Ledger{Store: store}
	if err := l.Begin(ctx, "i", "s", "p", "q", time.Now()); err != nil {
		t.Fatal(err)
	}
	if ok, err := l.Approve(ctx, "code", "s", []byte("payload"), "i"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	clear(reads)
	if ok, err := l.Publish(ctx, "code", "s", "at"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	for _, key := range []string{"grant/code", "token/code"} {
		if reads[key] != 1 {
			t.Errorf("%s read %d times during redemption", key, reads[key])
		}
	}
	if err := store.Update(ctx, func(tx ax.Tx) error {
		v, err := tx.Token(ctx, "code")
		if err != nil {
			return err
		}
		v.Payload[0] = 'x'
		again, err := tx.Token(ctx, "code")
		if err != nil {
			return err
		}
		if string(again.Payload) != "payload" || again.UsedAt.IsZero() {
			return errors.New("aliased or stale credential")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestRecordIdentifierMismatch(t *testing.T) {
	ctx := t.Context()
	s := New()
	if err := (driver{s}).Update(ctx, "", func(tx kv.Tx) error {
		return tx.Set(ctx, "token/requested", []byte(`{"Digest":"other"}`))
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(ctx, func(tx ax.Tx) error {
		return tx.RevokeToken(ctx, "requested", time.Now())
	}); !errors.Is(err, ax.ErrConflict) {
		t.Fatalf("unexpected mismatched revocation: %v", err)
	}
	if err := s.View(ctx, func(r ax.Reader) error { _, err := r.Token(ctx, "other"); return err }); !errors.Is(err, ax.ErrNotFound) {
		t.Fatal(err)
	}
}
