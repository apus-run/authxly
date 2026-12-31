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

func TestAdminWorker(t *testing.T) {
	ctx := t.Context()
	store := memory.New()
	admin, err := ax.NewAdmin("https://id.example", store)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ax.NewAdmin("", store); !errors.Is(err, ax.ErrInvalid) {
		t.Fatal(err)
	}
	if _, err := admin.Worker(ax.WorkerConfig{BatchSize: 1001}); !errors.Is(err, ax.ErrInvalid) {
		t.Fatal(err)
	}
	client, err := admin.SaveClient(ctx, ax.Client{ID: "worker", Enabled: true, GrantTypes: []ax.GrantType{ax.GrantTypeClientCredentials}, Audiences: []string{"api"}, Scopes: []string{"read"}})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := admin.Clients().Client(ctx, "worker"); err != nil || got.Revision != client.Revision {
		t.Fatal(got, err)
	}
	if err := admin.RevokeSession(ctx, "session"); err != nil {
		t.Fatal(err)
	}
	ended := 0
	var events []ax.Event
	w, err := admin.Worker(ax.WorkerConfig{BatchSize: 1, EndSession: func(_ context.Context, ref ax.SessionRef) error {
		if ref != "session" {
			t.Fatal(ref)
		}
		ended++
		return nil
	}, Deliver: func(_ context.Context, e ax.Event) error { events = append(events, e); return nil }})
	if err != nil || ended != 0 {
		t.Fatal(err)
	}
	for i := range 3 {
		report, err := w.RunOnce(ctx)
		if err != nil || report.Events != min(1, 2-i) || report.Sessions != max(0, 1-i) {
			t.Fatal(report, err)
		}
	}
	if ended != 1 || len(events) != 2 || events[0].Issuer != "https://id.example" || events[1].Kind != ax.EventSessionEnded {
		t.Fatal(ended, events)
	}
	if pending, err := admin.LogoutPending(ctx, "session"); pending || err != nil {
		t.Fatal(pending, err)
	}
}
func TestWorkerIssuerAndCancellation(t *testing.T) {
	store := memory.New()
	a, _ := ax.NewAdmin("https://one.example", store)
	b, _ := ax.NewAdmin("https://two.example", store)
	if err := a.RevokeSession(t.Context(), "one"); err != nil {
		t.Fatal(err)
	}
	called := 0
	deliver := func(context.Context, ax.Event) error { called++; return nil }
	wrong, _ := b.Worker(ax.WorkerConfig{Deliver: deliver, StopOnError: true})
	if err := wrong.Run(t.Context()); !errors.Is(err, ax.ErrConflict) || called != 0 {
		t.Fatal(err, called)
	}
	w, _ := a.Worker(ax.WorkerConfig{Deliver: deliver})
	ctx, cancel := context.WithCancelCause(t.Context())
	stop := errors.New("host stopped")
	cancel(stop)
	if w.Run(ctx) != stop || called != 0 {
		t.Fatal("canceled worker claimed work")
	}
	if r, err := w.RunOnce(t.Context()); err != nil || r.Events != 1 || called != 1 {
		t.Fatal(r, err)
	}
}
func TestWorkerRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _ := ax.NewAdmin("https://one.example", memory.New())
		if err := a.RevokeSession(t.Context(), "s"); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		start := time.Now()
		failure := errors.New("retry")
		calls, failures := 0, 0
		w, err := a.Worker(ax.WorkerConfig{Interval: time.Minute, OnError: func(e error) {
			if !errors.Is(e, failure) {
				t.Fatal(e)
			}
			failures++
		}, Deliver: func(context.Context, ax.Event) error {
			calls++
			if calls == 1 {
				return failure
			}
			cancel()
			return nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Run(ctx); !errors.Is(err, context.Canceled) || calls != 2 || failures != 1 || time.Since(start) != time.Minute {
			t.Fatal(err, calls, failures, time.Since(start))
		}
	})
}
