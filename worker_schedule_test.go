package authxly_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/storage/memory"
)

func TestWorkerCatchesUpWithoutPollingDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		s := memory.New()
		const issuer = "https://op.example"
		admin, _ := ax.NewAdmin(issuer, s)
		if err := s.Update(ctx, func(tx ax.Tx) error {
			for i := range 1000 {
				if err := tx.AppendEvent(ctx, ax.Event{ID: fmt.Sprint(i), Kind: ax.EventGrantApproved, Issuer: issuer, OccurredAt: time.Now()}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		n := 0
		w, err := admin.Worker(ax.WorkerConfig{Deliver: func(context.Context, ax.Event) error { n++; return nil }})
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		start := time.Now()
		go func() { done <- w.Run(ctx) }()
		synctest.Wait()
		stop := errors.New("stopped by host")
		cancel(stop)
		if got := <-done; got != stop || n != 1000 || time.Since(start) != 0 {
			t.Fatal(got, n, time.Since(start))
		}
		if q, err := admin.Outbox().Status(t.Context()); err != nil || q.Pending != 0 {
			t.Fatal(q, err)
		}
	})
}

func TestWorkerIndependentQueues(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		l := ledger.Ledger{Store: memory.New(), Issuer: "https://op.example"}
		admin, _ := ax.NewAdmin(l.Issuer, l.Store)
		seedGrant(t, ctx, l, "pending", "code", "sid", "alice", "web", time.Now())
		if err := admin.RevokeSession(ctx, "sid"); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		var calls []time.Duration
		client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			calls = append(calls, time.Since(start))
			response := httptest.NewRecorder()
			response.WriteHeader(http.StatusInternalServerError)
			return response.Result(), nil
		})}
		w, err := admin.Worker(ax.WorkerConfig{
			Interval: time.Second, BatchSize: 1,
			Retry: ax.RetryPolicy{InitialDelay: time.Millisecond, MaxDelay: time.Millisecond},
			NotifyLogout: func(ctx context.Context, job ax.LogoutJob) error {
				return ax.DeliverBackChannelHTTP(ctx, client, "https://rp.example/logout", job.EventID)
			},
			Deliver: func(context.Context, ax.Event) error { return nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- w.Run(ctx) }()
		time.Sleep(8 * time.Second)
		synctest.Wait()
		stats, err := admin.Outbox().Status(ctx)
		cancel()
		cause := <-done
		// OCC contention can add jitter to each otherwise exact interval.
		if err != nil || cause != context.Canceled || stats.Pending != 0 || len(calls) != 4 {
			t.Fatal(err, cause, stats, calls)
		}
		for i, expected := range []time.Duration{0, time.Second, 3 * time.Second, 7 * time.Second} {
			if calls[i] < expected || calls[i] > expected+100*time.Millisecond {
				t.Fatal(err, cause, stats, calls)
			}
		}
	})
}

type failingCleanup struct {
	ax.Store
	calls []time.Duration
	start time.Time
}

func (s *failingCleanup) DeleteExpired(ctx context.Context, before time.Time, limit int) (int, error) {
	s.calls = append(s.calls, time.Since(s.start))
	if len(s.calls) == 4 {
		return 0, nil
	}
	return 0, errors.New("private-failure")
}

func TestWorkerQueueBackoffCapAndReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &failingCleanup{Store: memory.New(), start: time.Now()}
		a, _ := ax.NewAdmin("https://op.example", s)
		if _, err := a.Worker(ax.WorkerConfig{MaxBackoff: -1}); !errors.Is(err, ax.ErrInvalid) {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		stop := errors.New("shutdown")
		failures := 0
		w, err := a.Worker(ax.WorkerConfig{Interval: time.Second, MaxBackoff: 3 * time.Second, OnError: func(error) {
			failures++
			if failures == 5 {
				cancel(stop)
			}
		}})
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Run(ctx); err != stop {
			t.Fatal(err)
		}
		want := []time.Duration{0, time.Second, 3 * time.Second, 6 * time.Second, 7 * time.Second, 8 * time.Second}
		if !slices.Equal(s.calls, want) {
			t.Fatalf("got %v, want %v", s.calls, want)
		}
	})
}

func TestWorkerBatchSignal(t *testing.T) {
	a, _ := ax.NewAdmin("https://op.example", memory.New())
	if err := a.RevokeSession(t.Context(), "s"); err != nil {
		t.Fatal(err)
	}
	w, err := a.Worker(ax.WorkerConfig{BatchSize: 1, Deliver: func(context.Context, ax.Event) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if r, err := w.RunOnce(t.Context()); err != nil || !r.Backlog || r.Events != 1 {
		t.Fatal(r, err)
	}
	if r, err := w.RunOnce(t.Context()); err != nil || r.Backlog || r.Events != 0 {
		t.Fatal(r, err)
	}
}
