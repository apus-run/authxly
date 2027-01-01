// Package storetest checks authxly.Store implementations through their public API.
package storetest

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
)

// Run exercises the supplied implementation directly. Each call to fresh
// must return an empty, isolated store for a single subtest.
func Run(t *testing.T, fresh func() ax.Store) {
	t.Helper()
	t.Run("absent", func(t *testing.T) { absent(t, fresh()) })
	t.Run("queue-overlay", func(t *testing.T) { queueOverlay(t, fresh()) })
	t.Run("queue", func(t *testing.T) { queue(t, fresh()) })
	t.Run("concurrent-claims", func(t *testing.T) { concurrentClaims(t, fresh()) })
	t.Run("independent", func(t *testing.T) { independent(t, fresh()) })
	t.Run("skew", func(t *testing.T) { skew(t, fresh(), false) })
	t.Run("empty-claim-skew", func(t *testing.T) { skew(t, fresh(), true) })
	t.Run("expiry", func(t *testing.T) { expiry(t, fresh()) })
	t.Run("domain", func(t *testing.T) { domain(t, fresh()) })
	t.Run("lifecycle", func(t *testing.T) { lifecycle(t, fresh()) })
	t.Run("values", func(t *testing.T) {
		ctx := t.Context()
		s := fresh()
		if err := s.Update(ctx, func(tx ax.Tx) error {
			if err := tx.StateTx().Delete(ctx, "absent"); err != nil {
				return err
			}
			v := []byte("abc")
			if err := tx.StateTx().Set(ctx, "x", v); err != nil {
				return err
			}
			v[0] = 'z'
			got, err := tx.State().Get(ctx, "x")
			if err != nil || string(got) != "abc" {
				return errors.New("read own write or input isolation failed")
			}
			got[0] = 'q'
			return tx.StateTx().Set(ctx, "empty", nil)
		}); err != nil {
			t.Fatal(err)
		}
		expect(t, s, "x", "abc")
		expect(t, s, "empty", "")
		missing(t, fresh(), "x")
		err := s.Update(ctx, func(tx ax.Tx) error {
			if err := tx.StateTx().Delete(ctx, "x"); err != nil {
				return err
			}
			if _, err := tx.State().Get(ctx, "x"); !errors.Is(err, ax.ErrNotFound) {
				return errors.New("deleted value still visible")
			}
			if err := tx.StateTx().Set(ctx, "y", []byte("y")); err != nil {
				return err
			}
			return ax.ErrDenied
		})
		if !ax.IsDenied(err) {
			t.Fatalf("rollback: %v", err)
		}
		expect(t, s, "x", "abc")
		missing(t, s, "y")
	})
	t.Run("callback-errors", func(t *testing.T) {
		ctx := t.Context()
		s := fresh()
		for _, cause := range []error{ax.ErrDenied, ax.ErrConflict, ax.ErrCommitUnknown, context.Canceled} {
			calls := 0
			err := s.Update(ctx, func(tx ax.Tx) error {
				calls++
				if err := tx.StateTx().Set(ctx, "x", []byte("temporary")); err != nil {
					return err
				}
				return cause
			})
			if !errors.Is(err, cause) || calls != 1 {
				t.Fatalf("callback error %v: calls=%d, err=%v", cause, calls, err)
			}
			missing(t, s, "x")
		}
		// A callback panic must roll back and release locks before propagating.
		sentinel := errors.New("test panic")
		func() {
			defer func() {
				if recover() != sentinel {
					t.Fatal("store swallowed or changed panic")
				}
			}()
			_ = s.Update(ctx, func(tx ax.Tx) error {
				if err := tx.StateTx().Set(ctx, "x", []byte("temporary")); err != nil {
					return err
				}
				panic(sentinel)
			})
		}()
		missing(t, s, "x")
	})
	t.Run("cancel", func(t *testing.T) {
		s := fresh()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		err := s.Update(ctx, func(tx ax.Tx) error {
			if err := tx.StateTx().Set(ctx, "x", []byte("new")); err != nil {
				return err
			}
			cancel()
			return nil
		})
		if !errors.Is(err, context.Canceled) || errors.Is(err, ax.ErrCommitUnknown) {
			t.Fatalf("canceled write: %v", err)
		}
		missing(t, s, "x")
		if err := s.View(ctx, func(ax.Reader) error { t.Fatal("read after cancellation"); return nil }); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled view: %v", err)
		}
		if err := s.Update(ctx, func(ax.Tx) error { t.Fatal("write after cancellation"); return nil }); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled update: %v", err)
		}
	})
	t.Run("snapshot", func(t *testing.T) { snapshot(t, fresh()) })
	t.Run("single-winner", func(t *testing.T) {
		l := ledger.Ledger{Store: fresh()}
		ctx := t.Context()
		race := func(fn func() (bool, error)) {
			var wg sync.WaitGroup
			var winners atomic.Int32
			start := make(chan struct{})
			for range 8 {
				wg.Go(func() {
					<-start
					ok, err := fn()
					if err != nil && (!errors.Is(err, ax.ErrConflict) || errors.Is(err, ax.ErrCommitUnknown)) {
						t.Errorf("race: %v", err)
					}
					if ok {
						winners.Add(1)
					}
				})
			}
			close(start)
			wg.Wait()
			if winners.Load() != 1 {
				t.Fatalf("winners=%d, want 1", winners.Load())
			}
		}
		race(func() (bool, error) {
			err := l.Begin(ctx, "p", "ref", "proof", "q", time.Now())
			if errors.Is(err, ax.ErrDuplicate) && !errors.Is(err, ax.ErrCommitUnknown) {
				return false, nil
			}
			return err == nil, err
		})
		race(func() (bool, error) { return l.Approve(ctx, "code", "ref", nil, "p") })
		race(func() (bool, error) { return l.Publish(ctx, "code", "ref", "at") })
		if ok, err := l.Committed(ctx, "token", "at"); err != nil || !ok {
			t.Fatalf("winning token not persisted: %v", err)
		}
	})
	t.Run("retry", func(t *testing.T) {
		ctx := t.Context()
		s := fresh()
		// Simulate a proven rollback and a competing update before retry.
		l := ledger.Ledger{Store: s}
		if err := l.Begin(ctx, "p", "ref", "proof", "q", time.Now()); err != nil {
			t.Fatal(err)
		}
		retrying := ledger.Ledger{Store: RetryOnce(s, func() error { return l.RevokeSession(ctx, "ref") })}
		ok, err := retrying.Approve(ctx, "code", "ref", nil, "p")
		if err != nil || ok {
			t.Fatalf("discarded attempt returned approval: %v, %v", ok, err)
		}
		if ok, err := l.Committed(ctx, "grant", "code"); err != nil || ok {
			t.Fatalf("uncommitted approval visible: %v", err)
		}
		var delivered int
		n, err := l.DeliverEvents(ctx, 10, func(_ context.Context, e ax.Event) error {
			if e.Kind == ax.EventGrantApproved {
				t.Error("rolled-back event delivered")
			}
			delivered++
			return nil
		})
		if err != nil || n != 2 || delivered != 2 {
			t.Fatalf("delivery: %d/%d, %v", n, delivered, err)
		}
	})
	t.Run("unknown", func(t *testing.T) {
		ctx := t.Context()
		s := fresh()
		l := ledger.Ledger{Store: s}
		if err := l.Begin(ctx, "p", "ref", "proof", "q", time.Now()); err != nil {
			t.Fatal(err)
		}
		lost := &lostAck{Store: s}
		l.Store = lost
		ok, err := l.Approve(ctx, "code", "ref", nil, "p")
		if ok || !errors.Is(err, ax.ErrCommitUnknown) || lost.calls != 1 {
			t.Fatalf("ambiguous approval: %v, %v, calls=%d", ok, err, lost.calls)
		}
		if committed, e := l.Committed(ctx, "grant", "code"); e != nil || !committed {
			t.Fatalf("committed approval missing: %v", e)
		}
		l.Store = s
		var kinds []string
		_, err = l.DeliverEvents(ctx, 10, func(_ context.Context, event ax.Event) error {
			kinds = append(kinds, event.Kind)
			return nil
		})
		if err != nil || !slices.Equal(kinds, []string{ax.EventInteractionStarted, ax.EventGrantApproved}) {
			t.Fatalf("unexpected events after lost reply: %v, %v", kinds, err)
		}
	})
}

func expect(t *testing.T, s ax.Store, key, want string) {
	t.Helper()
	got, err := ax.Get(t.Context(), s, key)
	if err != nil || string(got) != want {
		t.Fatalf("%s=%q, %v; want %q", key, got, err, want)
	}
}

func missing(t *testing.T, s ax.Store, key string) {
	t.Helper()
	if _, err := ax.Get(t.Context(), s, key); !errors.Is(err, ax.ErrNotFound) {
		t.Fatalf("%s: want ErrNotFound, got %v", key, err)
	}
}

func snapshot(t *testing.T, s ax.Store) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	write := func(value string) error {
		return s.Update(ctx, func(tx ax.Tx) error {
			if err := tx.StateTx().Set(ctx, "a", []byte(value)); err != nil {
				return err
			}
			return tx.StateTx().Set(ctx, "b", []byte(value))
		})
	}
	if err := write("old"); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var writeErr error
	started := false
	calls := 0
	err := s.View(ctx, func(r ax.Reader) error {
		calls++
		if calls != 1 {
			return errors.New("view callback repeated")
		}
		a, err := r.State().Get(ctx, "a")
		if err != nil || string(a) != "old" {
			return errors.New("initial read failed")
		}
		a[0] = 'X'
		started = true
		writing := make(chan struct{})
		go func() {
			close(writing)
			writeErr = write("new")
			close(done)
		}()
		<-writing
		// Serialized writers may wait for this view. Snapshot writers can
		// finish immediately. Neither case may expose mixed values.
		select {
		case <-done:
		case <-time.After(50 * time.Millisecond):
		}
		for _, k := range []string{"a", "b"} {
			got, err := r.State().Get(ctx, k)
			if err != nil {
				return err
			}
			if string(got) != "old" {
				return errors.New("inconsistent snapshot or aliased read")
			}
		}
		return nil
	})
	if started {
		<-done
		if writeErr != nil {
			t.Fatal(writeErr)
		}
	}
	if calls != 1 || !started || err != nil && !errors.Is(err, ax.ErrConflict) {
		t.Fatalf("view: %v, calls=%d", err, calls)
	}
	expect(t, s, "b", "new")
}

// RetryOnce wraps a test store to force one rollback per successful Update
// callback before running it again. The optional between hook runs outside
// the transaction. Use only in tests, with a store that supports rollback.
func RetryOnce(store ax.Store, between func() error) ax.Store {
	return retryStore{store, between}
}

type retryStore struct {
	ax.Store
	between func() error
}

func (s retryStore) Update(ctx context.Context, fn func(ax.Tx) error) error {
	if fn == nil {
		return ax.ErrInvalid
	}
	abort := errors.New("discard first attempt")
	err := s.Store.Update(ctx, func(tx ax.Tx) error {
		if err := fn(tx); err != nil {
			return err
		}
		return abort
	})
	// A joined rollback or cleanup error is not proof of a clean abort.
	if err != abort {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.between != nil {
		if err := s.between(); err != nil {
			return err
		}
	}
	return s.Store.Update(ctx, fn)
}

type lostAck struct {
	ax.Store
	calls int
}

func (s *lostAck) Update(ctx context.Context, fn func(ax.Tx) error) error {
	s.calls++
	if err := s.Store.Update(ctx, fn); err != nil {
		return err
	}
	return ax.ErrCommitUnknown
}
