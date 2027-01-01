package memory

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/exchangegate"
	"github.com/apus-run/authxly/storage/kv"
)

func TestPublicationCancellationAndPartitionIsolation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := New()
		locked := s.partition("").publish
		locked <- struct{}{}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		write := func(tx ax.Tx) error { return tx.StateTx().Set(t.Context(), "receipt/test", []byte("v")) }
		go func() { done <- s.Update(ctx, write) }()
		synctest.Wait()
		if len(done) != 0 {
			t.Fatal("writer bypassed publication lock")
		}
		if err := kv.Namespace(s, "other").Update(t.Context(), write); err != nil {
			t.Fatal(err)
		}
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		<-locked
		if err := s.View(t.Context(), func(r ax.Reader) error {
			_, err := r.State().Get(t.Context(), "receipt/test")
			return err
		}); !errors.Is(err, ax.ErrNotFound) {
			t.Fatal("canceled write published", err)
		}
		if err := s.Update(t.Context(), write); err != nil {
			t.Fatal(err)
		}
	})
}

func TestExchangeAdmissionAcrossDecorators(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := New()
		wrap := func(src kv.Source) *kv.Store {
			p, err := kv.Protect(src, make([]byte, 32))
			if err != nil {
				t.Fatal(err)
			}
			return p
		}
		a := kv.Namespace(wrap(s), "one")
		b := wrap(kv.Namespace(s, "one"))
		c := exchangegate.WithSubject(t.Context(), "alice")
		release := make(chan struct{})
		held := make(chan error, 1)
		go func() { held <- a.Update(c, func(tx ax.Tx) error { <-release; return ax.ErrCommitUnknown }) }()
		synctest.Wait()
		calls := 0
		nop := func(ax.Tx) error { calls++; return nil }
		// A waiting exchange does not run the transaction or hold the partition.
		deadline, cancel := context.WithTimeout(c, time.Millisecond)
		defer cancel()
		if err := b.Update(deadline, nop); !errors.Is(err, context.DeadlineExceeded) || calls != 0 {
			t.Fatal("queued call executed", err, calls)
		}
		for _, other := range []ax.Store{kv.Namespace(s, "two"), kv.Namespace(New(), "one")} {
			if err := other.Update(c, nop); err != nil {
				t.Fatal(err)
			}
		}
		if err := b.Update(exchangegate.WithSubject(t.Context(), "bob"), nop); err != nil {
			t.Fatal(err)
		}
		if err := b.Update(t.Context(), nop); err != nil {
			t.Fatal(err)
		}
		close(release)
		if err := <-held; !errors.Is(err, ax.ErrCommitUnknown) {
			t.Fatal(err)
		}
		if err := b.Update(c, nop); err != nil || calls != 5 {
			t.Fatal(err, calls)
		}
	})
}

func TestSlowCallbackDoesNotPublishStaleSnapshot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := New()
		c := t.Context()
		const key = "receipt/version"
		write := func(value string) error {
			return s.Update(c, func(tx ax.Tx) error { return tx.StateTx().Set(c, key, []byte(value)) })
		}
		if err := write("old"); err != nil {
			t.Fatal(err)
		}
		release := make(chan struct{})
		done := make(chan error, 1)
		attempts := 0
		go func() {
			done <- s.Update(c, func(tx ax.Tx) error {
				attempts++
				v, err := tx.State().Get(c, key)
				if err != nil {
					return err
				}
				if attempts == 1 {
					<-release
				}
				if attempts == 2 && string(v) != "new" {
					t.Errorf("stale transaction published %q", v)
				}
				return tx.StateTx().Set(c, key, append(v, '!'))
			})
		}()
		synctest.Wait()
		if err := write("new"); err != nil {
			t.Fatal(err)
		}
		close(release)
		if err := <-done; err != nil || attempts != 2 {
			t.Fatal(err, attempts)
		}
		if err := s.View(c, func(r ax.Reader) error {
			v, err := r.State().Get(c, key)
			if string(v) != "new!" {
				t.Errorf("lost update %q", v)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	})
}

func TestCancelLargeCleanupAtPublication(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := t.Context()
		s := New()
		now := time.Now()
		if err := s.Update(c, func(tx ax.Tx) error {
			for i := range 1000 {
				k := "receipt/" + strconv.Itoa(i)
				if err := tx.StateTx().Set(c, k, []byte("value")); err != nil {
					return err
				}
				if err := tx.StateTx().Expire(c, k, now); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		before := s.partition("").Load()
		lock := s.partition("").publish
		lock <- struct{}{}
		ctx, cancel := context.WithCancel(c)
		defer cancel()
		result := make(chan error, 1)
		go func() {
			n, err := s.DeleteExpired(ctx, now, 1000)
			if n != 0 {
				t.Errorf("uncommitted count %d", n)
			}
			result <- err
		}()
		synctest.Wait()
		if len(result) > 0 {
			t.Fatal("cleanup bypassed lock")
		}
		cancel()
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		<-lock
		if s.partition("").Load() != before {
			t.Fatal("published canceled cleanup")
		}
		if n, err := s.DeleteExpired(c, now, 1000); err != nil || n != 1000 {
			t.Fatal(n, err)
		}
	})
}
