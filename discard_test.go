package authxly_test

import (
	"context"
	"errors"
	"testing"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/memory"
	"github.com/apus-run/authxly/storetest"
)

func TestDiscardChecksHeadAndObservesOnce(t *testing.T) {
	ctx := t.Context()
	var observations []ax.Observation
	obs := ax.Observer(func(_ context.Context, o ax.Observation) {
		if o.Operation == "outbox.discard" {
			observations = append(observations, o)
		}
	})
	store := obs.Store(storetest.RetryOnce(memory.New(), nil))
	a, _ := ax.NewAdmin("https://op.example", store)
	for _, ref := range []ax.SessionRef{"one", "two"} {
		if err := a.RevokeSession(ctx, ref); err != nil {
			t.Fatal(err)
		}
	}
	failure := errors.New("unavailable")
	w, err := a.Worker(ax.WorkerConfig{Retry: ax.RetryPolicy{MaxAttempts: 1}, Deliver: func(context.Context, ax.Event) error { return failure }})
	if err != nil {
		t.Fatal(err)
	}
	if r, err := w.RunOnce(ctx); r.Dead != 2 || !errors.Is(err, failure) {
		t.Fatal(r, err)
	}
	first, err := a.Outbox().DeadLetter(ctx)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := ax.NewAdmin("https://other.example", store)
	if err := other.Outbox().Discard(ctx, first.Event.ID); !errors.Is(err, ax.ErrConflict) {
		t.Fatal(err)
	}
	if err := a.Outbox().Discard(ctx, ""); !errors.Is(err, ax.ErrInvalid) {
		t.Fatal(err)
	}
	if err := a.Outbox().Discard(ctx, "wrong"); !errors.Is(err, ax.ErrConflict) {
		t.Fatal(err)
	}
	if err := a.Outbox().Discard(ctx, first.Event.ID); err != nil {
		t.Fatal(err)
	}
	if err := a.Outbox().Discard(ctx, first.Event.ID); !errors.Is(err, ax.ErrConflict) {
		t.Fatal(err)
	}
	if next, err := a.Outbox().DeadLetter(ctx); err != nil || next.Event.Reference != "two" {
		t.Fatal(next, err)
	}
	if q, err := a.Outbox().Status(ctx); err != nil || q.Dead != 1 || q.Pending != 0 {
		t.Fatal(q, err)
	}
	if len(observations) != 1 || observations[0].Count != 1 || observations[0].Outcome != "ok" {
		t.Fatal(observations)
	}
}
