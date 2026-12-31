package authxly_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/memory"
	port "github.com/apus-run/authxly/store"
	"github.com/apus-run/authxly/storetest"
)

func TestObserver(t *testing.T) {
	var logs bytes.Buffer
	observer := ax.LogObserver(slog.New(slog.NewJSONHandler(&logs, nil)))
	handler := observer.Middleware(ax.EndpointToken, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) }))
	r := httptest.NewRequest("GET", "https://id.example/token?code=private-marker", nil)
	r.Header.Set("Authorization", "private-marker")
	handler.ServeHTTP(httptest.NewRecorder(), r)
	store := observer.Store(memory.New())
	admin, _ := ax.NewAdmin("https://issuer.example", store)
	if err := admin.RevokeSession(t.Context(), "private-marker"); err != nil {
		t.Fatal(err)
	}
	w, _ := admin.Worker(ax.WorkerConfig{Observer: observer, Deliver: func(context.Context, ax.Event) error { return errors.New("private-marker") }})
	if report, err := w.RunOnce(t.Context()); err == nil || report.Retried != 1 {
		t.Fatal(report, err)
	}
	for _, label := range []string{"store.update", "token", "401", "outbox.retry", "worker.run"} {
		if !strings.Contains(logs.String(), label) {
			t.Fatal("missing", label, logs.String())
		}
	}
	if strings.Contains(logs.String(), "private-marker") {
		t.Fatal("leaked private value")
	}
}

func TestObserverRecordsFinalAttempt(t *testing.T) {
	calls := 0
	obs := ax.Observer(func(_ context.Context, o ax.Observation) {
		calls++
		if o.Operation != "store.update" || o.Outcome != "ok" {
			t.Error(o)
		}
		panic("sink unavailable")
	})
	s := obs.Store(storetest.RetryOnce(memory.New(), nil))
	attempts := 0
	if err := s.Update(t.Context(), func(tx ax.Tx) error { attempts++; return tx.StateTx().Set(t.Context(), "x", []byte("ok")) }); err != nil || calls != 1 || attempts != 2 {
		t.Fatal(err, calls, attempts)
	}
}

type panicLogHandler struct{ slog.Handler }

func (panicLogHandler) Handle(context.Context, slog.Record) error { panic("unavailable logger") }

func TestWorkerFallbackLogger(t *testing.T) {
	var buf bytes.Buffer
	saved := slog.Default()
	defer slog.SetDefault(saved)
	handler := slog.NewJSONHandler(&buf, nil)
	slog.SetDefault(slog.New(handler))
	s := &failingCleanup{Store: memory.New()}
	a, _ := ax.NewAdmin("https://op.example", s)
	w, _ := a.Worker(ax.WorkerConfig{})
	if _, err := w.RunOnce(t.Context()); err == nil || !strings.Contains(buf.String(), "cleanup") || strings.Contains(buf.String(), "private-failure") {
		t.Fatal(err, buf.String())
	}
	slog.SetDefault(slog.New(panicLogHandler{handler}))
	if _, err := w.RunOnce(t.Context()); err == nil {
		t.Fatal("missing store error")
	}
}

func TestQueueObservationsCommitOnly(t *testing.T) {
	var got []ax.Observation
	o := ax.Observer(func(_ context.Context, v ax.Observation) { got = append(got, v) })
	s := o.Store(storetest.RetryOnce(memory.New(), nil))
	ctx := t.Context()
	if err := s.Update(ctx, func(tx ax.Tx) error { return tx.Enqueue(ctx, "private", time.Time{}, []byte("secret")) }); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(ctx, func(tx ax.Tx) error {
		if _, err := tx.Claim(ctx, port.Claim{Queue: "private", Limit: 1, Now: time.Now(), Lease: time.Minute}); err != nil {
			return err
		}
		return ax.ErrDenied
	}); !errors.Is(err, ax.ErrDenied) {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].Operation != "store.update" || got[0].Attempts != 2 || got[1].Operation != "queue.enqueue" || got[1].Count != 1 || got[2].Outcome != "denied" {
		t.Fatal(got)
	}
}

func TestObservedProtocolQueues(t *testing.T) {
	ctx := t.Context()
	var counts []int
	obs := ax.Observer(func(_ context.Context, o ax.Observation) {
		if o.Operation == "queue.enqueue" {
			counts = append(counts, o.Count)
		}
	})
	a, err := ax.NewAdmin("https://op.example", obs.Store(storetest.RetryOnce(memory.New(), nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.RevokeSession(ctx, "first"); err != nil {
		t.Fatal(err)
	}
	if err := a.Outbox().SetEventRecording(ctx, false); err != nil {
		t.Fatal(err)
	}
	if err := a.RevokeSession(ctx, "second"); err != nil {
		t.Fatal(err)
	}
	if len(counts) != 2 || counts[0] != 2 || counts[1] != 1 {
		t.Fatalf("want session + event then session only, got %v", counts)
	}
}
