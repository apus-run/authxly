package storetest

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	port "github.com/apus-run/authxly/store"
)

// Stall the first attempt after its write. An unrelated transaction must
// still be able to commit, including its event and expiry.
func independent(t *testing.T, s ax.Store) {
	ctx := t.Context()
	ready, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	write := func(c context.Context, k string, pause bool) error {
		var once sync.Once
		return s.Update(c, func(tx ax.Tx) error {
			if err := tx.StateTx().Set(c, k, []byte(k)); err != nil {
				return err
			}
			if err := tx.StateTx().Expire(c, k, time.Now().Add(time.Hour)); err != nil {
				return err
			}
			if err := tx.AppendEvent(c, ax.Event{ID: k, Kind: ax.EventGrantApproved, OccurredAt: time.Now()}); err != nil {
				return err
			}
			if _, err := tx.Jobs(c, port.QueueQuery{Queue: "another", Limit: 1}); err != nil {
				return err
			}
			if pause {
				once.Do(func() { close(ready); <-release })
			}
			return nil
		})
	}
	go func() { done <- write(ctx, "left", true) }()
	select {
	case err := <-done:
		t.Fatal("first write", err)
	case <-ready:
	}
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	err := write(c, "right", false)
	close(release)
	if first := <-done; err != nil || first != nil {
		t.Fatal("disjoint transaction blocked", err, first)
	}
	expect(t, s, "left", "left")
	expect(t, s, "right", "right")
}

// Two writers observe absence and each tries to insert the opposite key.
// A serial outcome has exactly one winner, even across callback retries.
func skew(t *testing.T, s ax.Store, queue bool) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var entered atomic.Int32
	barrier := make(chan struct{})
	results := make(chan error, 2)
	for _, pair := range [][2]string{{"left", "right"}, {"right", "left"}} {
		go func() {
			results <- s.Update(ctx, func(tx ax.Tx) error {
				// Substitute an empty Claim for the left key to test
				// queue phantoms in the same commit as a business write.
				if queue && pair[0] == "left" {
					jobs, err := tx.Claim(ctx, port.Claim{Queue: "left", Limit: 1, Now: time.Now(), Lease: time.Minute})
					if err != nil {
						return err
					}
					if len(jobs) != 0 {
						return ax.ErrDenied
					}
				} else {
					_, err := tx.State().Get(ctx, pair[0])
					if err == nil {
						return ax.ErrDenied
					}
					if !errors.Is(err, ax.ErrNotFound) {
						return err
					}
				}
				if entered.Add(1) == 2 {
					close(barrier)
				}
				select {
				case <-barrier:
				case <-ctx.Done():
					return ctx.Err()
				}
				if queue && pair[1] == "left" {
					return tx.Enqueue(ctx, "left", time.Time{}, []byte("job"))
				}
				return tx.StateTx().Set(ctx, pair[1], []byte("yes"))
			})
		}()
	}
	var wins, denied int
	for range 2 {
		err := <-results
		switch {
		case err == nil:
			wins++
		case errors.Is(err, ax.ErrDenied):
			denied++
		default:
			t.Errorf("unexpected conflict outcome: %v", err)
		}
	}
	if wins != 1 || denied != 1 {
		t.Fatalf("write skew: winners %d denied %d", wins, denied)
	}
}

// A single dependency is not a write-skew cycle. Refresh a missing-key
// observation if another insert was already committed before validation.
func absent(t *testing.T, s ax.Store) {
	c, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ready, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	var once sync.Once
	go func() {
		done <- s.Update(c, func(tx ax.Tx) error {
			_, err := tx.State().Get(c, "flag")
			if err == nil {
				return ax.ErrDenied
			}
			if !errors.Is(err, ax.ErrNotFound) {
				return err
			}
			once.Do(func() { close(ready); <-release })
			return tx.StateTx().Set(c, "stale", []byte("bad"))
		})
	}()
	select {
	case <-ready:
	case e := <-done:
		t.Fatal(e)
	}
	err := s.Update(c, func(tx ax.Tx) error { return tx.StateTx().Set(c, "flag", []byte("yes")) })
	close(release)
	if e := <-done; err != nil || !errors.Is(e, ax.ErrDenied) {
		t.Fatal("missing read not rechecked", err, e)
	}
	missing(t, s, "stale")
}
