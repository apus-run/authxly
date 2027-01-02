package authxly_test

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/memory"
)

func TestOutboxIsolation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		store := memory.New()
		const issuer = "https://issuer.example"
		admin, _ := ax.NewAdmin(issuer, store)
		for _, ref := range []ax.SessionRef{"bad", "good"} {
			if err := admin.RevokeSession(ctx, ref); err != nil {
				t.Fatal(err)
			}
		}
		var ids []string
		failed := errors.New("private callback detail")
		cfg := ax.WorkerConfig{Retry: ax.RetryPolicy{MaxAttempts: 3, InitialDelay: time.Second, MaxDelay: 2 * time.Second}, Deliver: func(_ context.Context, e ax.Event) error {
			ids = append(ids, e.ID)
			if e.Reference == "bad" {
				return failed
			}
			return nil
		}}
		run := func() (ax.WorkReport, error) {
			w, err := admin.Worker(cfg)
			if err != nil {
				t.Fatal(err)
			}
			return w.RunOnce(ctx)
		}
		if r, err := run(); !errors.Is(err, failed) || r.Events != 1 || r.Retried != 1 || len(ids) != 2 {
			t.Fatal(r, err, ids)
		}
		if _, err := run(); err != nil || len(ids) != 2 {
			t.Fatal("backoff", err)
		}
		time.Sleep(time.Second)
		if r, err := run(); !errors.Is(err, failed) || r.Retried != 1 || len(ids) != 3 {
			t.Fatal(r, err)
		}
		time.Sleep(time.Second)
		if _, err := run(); err != nil || len(ids) != 3 {
			t.Fatal("early retry", err)
		}
		time.Sleep(time.Second)
		if r, err := run(); !errors.Is(err, failed) || r.Dead != 1 || len(ids) != 4 {
			t.Fatal(r, err)
		}
		status, err := admin.Outbox().Status(ctx)
		if err != nil || status.Pending != 0 || status.Dead != 1 {
			t.Fatal(status, err)
		}
		letter, err := admin.Outbox().DeadLetter(ctx)
		if err != nil || letter.Event.ID != ids[0] || letter.Attempts != 3 || letter.FailedAt.IsZero() {
			t.Fatal(letter, err)
		}
		if err := admin.Outbox().Requeue(ctx, "wrong"); !errors.Is(err, ax.ErrConflict) {
			t.Fatal(err)
		}
		if err := admin.Outbox().Requeue(ctx, ids[0]); err != nil {
			t.Fatal(err)
		}
		if err := admin.Outbox().Requeue(ctx, ids[0]); !errors.Is(err, ax.ErrNotFound) {
			t.Fatal(err)
		}
		cfg.Deliver = func(_ context.Context, e ax.Event) error { ids = append(ids, e.ID); return nil }
		if r, err := run(); err != nil || r.Events != 1 || len(ids) != 5 || ids[0] != ids[2] || ids[0] != ids[3] || ids[0] != ids[4] {
			t.Fatal(r, err, ids)
		}
	})
}

func TestDeferredHeadYieldsAndBudgetValidation(t *testing.T) {
	ctx := t.Context()
	admin, _ := ax.NewAdmin("https://id.example", memory.New())
	for _, p := range []ax.RetryPolicy{{MaxAttempts: -1}, {InitialDelay: -1}, {InitialDelay: time.Minute, MaxDelay: time.Second}} {
		if _, err := admin.Worker(ax.WorkerConfig{Retry: p}); !errors.Is(err, ax.ErrInvalid) {
			t.Fatal(p, err)
		}
	}
	failure := errors.New("unavailable")
	var calls int
	w, _ := admin.Worker(ax.WorkerConfig{BatchSize: 1, Retry: ax.RetryPolicy{InitialDelay: time.Minute}, Deliver: func(_ context.Context, e ax.Event) error {
		calls++
		if e.Reference == "slow" {
			return failure
		}
		return nil
	}})
	if err := admin.RevokeSession(ctx, "slow"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.RunOnce(ctx); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	if err := admin.RevokeSession(ctx, "ready"); err != nil {
		t.Fatal(err)
	}
	if r, err := w.RunOnce(ctx); err != nil || r.Events != 1 || calls != 2 {
		t.Fatal(r, err, calls)
	}
	if r, err := w.RunOnce(ctx); err != nil || r.Events != 0 || calls != 2 {
		t.Fatal(r, err, calls)
	}
}

func TestManagedDeliveryKeepsRunning(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		a, _ := ax.NewAdmin("https://id.example", memory.New())
		if err := a.RevokeSession(ctx, "bad"); err != nil {
			t.Fatal(err)
		}
		if err := a.RevokeSession(ctx, "good"); err != nil {
			t.Fatal(err)
		}
		w, _ := a.Worker(ax.WorkerConfig{Interval: time.Second, BatchSize: 1, Retry: ax.RetryPolicy{MaxAttempts: 1}, Deliver: func(ctx context.Context, e ax.Event) error {
			if e.Reference == "bad" {
				return errors.New("unavailable")
			}
			cancel()
			return nil
		}})
		if err := w.Run(ctx); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	})
}
