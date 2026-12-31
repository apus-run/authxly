package protocol_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/model"
)

const soakIssuer = "https://soak.example"
const soakRedirect = "https://client.example/callback"

func TestSoak(t *testing.T) {
	duration, err := time.ParseDuration(os.Getenv("SOAK_DURATION"))
	if err != nil || duration <= 0 {
		t.Fatal("positive SOAK_DURATION required")
	}
	required := map[string]string{"memory": "", "sqlite": "", "postgres": "AX_TEST", "mysql": "AUTHXLY_MYSQL_DSN", "redis": "AUTHXLY_REDIS", "redis-cluster": "AUTHXLY_REDIS_CLUSTER"}
	for _, name := range strings.Split(os.Getenv("SOAK_STORES"), ",") {
		env, ok := required[name]
		if !ok {
			t.Fatalf("unknown or duplicate store %q", name)
		}
		delete(required, name)
		if env != "" && os.Getenv(env) == "" || name == "postgres" && os.Getenv("AX_TEST") != "temporary" {
			t.Fatalf("missing disposable %s instance; use scripts/soak.sh", name)
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := backend(t, name)
			admin, err := ax.NewAdmin(soakIssuer, s)
			if err != nil {
				t.Fatal(err)
			}
			client := ax.Client{
				ID: "web", Enabled: true, GrantTypes: []ax.GrantType{ax.GrantTypeAuthorizationCode, ax.GrantTypeRefreshToken},
				RedirectURIs: []string{soakRedirect}, Audiences: []string{"api"}, Scopes: []string{"read"},
			}
			if !t.Run("clock", func(t *testing.T) { checkClockStep(t, backend(t, name), client) }) {
				return
			}
			if _, err = admin.SaveClient(t.Context(), client); err != nil {
				t.Fatal(err)
			}
			l := ledger.Ledger{Store: s, Issuer: soakIssuer}
			start := time.Now()
			var peak time.Duration
			var peakHeap uint64
			var peakG int
			cycles := 0
			var conflicts int
			for time.Since(start) < duration || cycles == 0 {
				began := time.Now()
				if err := round(t.Context(), s, l, admin, cycles, &conflicts); err != nil {
					t.Fatalf("round %d: %v", cycles, err)
				}
				cycles++
				peak = max(peak, time.Since(began))
				var mem runtime.MemStats
				runtime.ReadMemStats(&mem)
				peakHeap = max(peakHeap, mem.HeapAlloc)
				peakG = max(peakG, runtime.NumGoroutine())
				if cycles%60 == 0 {
					t.Logf("cycles=%d heap_bytes=%d goroutines=%d", cycles, mem.HeapAlloc, runtime.NumGoroutine())
				}
				// Bound fixture growth to four flows per second. Slow backends set their own pace.
				if left := min(time.Until(began.Add(time.Second)), time.Until(start.Add(duration))); left > 0 {
					select {
					case <-t.Context().Done():
						t.Fatal(t.Context().Err())
					case <-time.After(left):
					}
				}
			}
			t.Logf("elapsed=%s cycles=%d flows=%d effects=%d redeliveries=%d status_conflicts=%d max_round=%s peak_heap_bytes=%d peak_goroutines=%d",
				time.Since(start).Round(time.Millisecond), cycles, cycles*4, cycles*20, cycles, conflicts, peak, peakHeap, peakG)
		})
	}
}

// Each round starts with a burst of four independent protocol flows. The first
// consumer commits its effect and loses its acknowledgement. Redelivery must
// use the same event ID and must not apply that effect again.
func round(parent context.Context, s ax.Store, l ledger.Ledger, a *ax.Admin, n int, conflicts *int) error {
	ctx, cancel := context.WithTimeout(parent, 45*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	var failures [4]error
	for i := range failures {
		wg.Go(func() { failures[i] = soakFlow(ctx, l, strconv.Itoa(n*4+i)) })
	}
	wg.Wait()
	if err := errors.Join(failures[:]...); err != nil {
		return err
	}
	box := a.Outbox()
	status, err := box.Status(ctx)
	if err != nil {
		return err
	}
	if status.Pending != 20 || status.Dead != 0 {
		return fmt.Errorf("after burst: %+v", status)
	}
	apply := func(ctx context.Context, e ax.Event) error {
		if e.Issuer != soakIssuer || e.ID == "" {
			return errors.New("event identity missing")
		}
		return ax.UpdateOnce(ctx, s, e.ID, func(tx ax.Tx) error {
			key := "effects/" + e.Kind
			value, err := tx.State().Get(ctx, key)
			var count int
			if err == nil {
				count, err = strconv.Atoi(string(value))
			} else if errors.Is(err, ax.ErrNotFound) {
				err = nil
			}
			if err != nil {
				return err
			}
			return tx.StateTx().Set(ctx, key, []byte(strconv.Itoa(count+1)))
		})
	}
	var first string
	lost := errors.New("lost acknowledgement")
	firstWorker, err := a.Worker(ax.WorkerConfig{BatchSize: 1, Retry: ax.RetryPolicy{MaxAttempts: 1}, OnError: func(error) {},
		Deliver: func(c context.Context, e ax.Event) error {
			first = e.ID
			if err := apply(c, e); err != nil {
				return err
			}
			return lost
		}})
	if err != nil {
		return err
	}
	report, err := firstWorker.RunOnce(ctx)
	if !onlyFailure(err, lost) || report.Dead != 1 {
		return fmt.Errorf("quarantine: %+v, %v", report, err)
	}
	letter, err := box.DeadLetter(ctx)
	if err != nil {
		return err
	}
	if letter.Event.ID != first || letter.Attempts != 1 {
		return errors.New("dead-letter identity changed")
	}
	if err := box.Requeue(ctx, first); err != nil {
		return err
	}
	var replays atomic.Int32
	err = drain(ctx, a, conflicts, func(c context.Context, e ax.Event) error {
		if e.ID == first {
			replays.Add(1)
		}
		return apply(c, e)
	})
	if err != nil {
		return err
	}
	if replays.Load() != 1 {
		return fmt.Errorf("redeliveries=%d", replays.Load())
	}
	for _, kind := range []string{ax.EventGrantApproved, ax.EventCodeExchanged, ax.EventRefreshIssued, ax.EventRefreshRotated, ax.EventGrantRevoked} {
		value, err := ax.Get(ctx, s, "effects/"+kind)
		if err != nil || string(value) != strconv.Itoa(4*(n+1)) {
			return fmt.Errorf("%s effects=%s want=%d: %v", kind, value, 4*(n+1), err)
		}
	}
	return nil
}

// Run the real scheduler and join it before the next restart. Even handled
// callback failures in this healthy phase make the run fail.
func drain(ctx context.Context, a *ax.Admin, conflicts *int, apply ax.Deliver) error {
	run, stop := context.WithCancelCause(ctx)
	worker, err := a.Worker(ax.WorkerConfig{Interval: 5 * time.Millisecond, BatchSize: 8, Deliver: apply, OnError: stop})
	if err != nil {
		stop(err)
		return err
	}
	done := make(chan error, 1)
	go func() { done <- worker.Run(run) }()
	for {
		status, err := a.Outbox().Status(run)
		// A concurrent Redis acknowledgement can invalidate the read-only
		// snapshot between its two counts. Discard it and poll again. Never
		// replay a write, delivery or ambiguous result.
		if errors.Is(err, ax.ErrConflict) && !errors.Is(err, ax.ErrCommitUnknown) && run.Err() == nil {
			(*conflicts)++
		} else if err != nil {
			stop(err)
			<-done
			return context.Cause(run)
		}
		if err == nil && status.Pending == 0 && status.Dead == 0 {
			stop(nil)
			err = <-done
			if err != context.Canceled {
				return fmt.Errorf("stop worker: %v", err)
			}
			return ctx.Err()
		}
		select {
		case err := <-done:
			stop(err)
			return fmt.Errorf("worker exited before drain: %v", err)
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// Worker.RunOnce joins errors from independent queues. A cleanup failure
// alongside the injected error must still fail the campaign.
func onlyFailure(err, expected error) bool {
	if err == nil {
		return false
	}
	if group, ok := err.(interface{ Unwrap() []error }); ok {
		children := group.Unwrap()
		for _, e := range children {
			if !onlyFailure(e, expected) {
				return false
			}
		}
		return len(children) > 0
	}
	if cause := errors.Unwrap(err); cause != nil {
		return onlyFailure(cause, expected)
	}
	return err == expected
}

func TestSoakFailureAccounting(t *testing.T) {
	lost := errors.New("expected")
	if !onlyFailure(fmt.Errorf("queue: %w", errors.Join(lost)), lost) || onlyFailure(errors.Join(lost, context.DeadlineExceeded), lost) || onlyFailure(nil, lost) {
		t.Fatal("worker failure misclassified")
	}
}

func soakFlow(ctx context.Context, l ledger.Ledger, id string) error {
	a := ax.Access{ClientID: "web", Subject: ax.SubjectID(id), Audience: "api", Scopes: []string{"read"}}
	ok, err := l.ApproveSilent(ctx, "code"+id, id, nil, a, soakRedirect)
	if err != nil || !ok {
		return fmt.Errorf("approve: %v", err)
	}
	ok, err = l.PublishWithRefresh(ctx, ledger.RefreshIssue{GrantID: ax.GrantID("code" + id), SessionRef: ax.SessionRef(id), FamilyID: ax.FamilyID(id), AccessHash: "at" + id, RefreshHash: "rt" + id, TTL: time.Hour})
	if err != nil || !ok {
		return fmt.Errorf("redeem: %v", err)
	}
	_, ok, err = l.RotateRefresh(ctx, ledger.Rotation{RefreshHash: "rt" + id, NextRefreshHash: "next" + id, AccessHash: "fresh" + id, ClientID: "web", TTL: time.Hour})
	if err != nil || !ok {
		return fmt.Errorf("rotate: %v", err)
	}
	var first, inspected time.Time
	l.Now = func() time.Time {
		inspected = time.Now()
		if first.IsZero() {
			first = inspected
		}
		return inspected
	}
	tok, err := l.InspectAccessToken(ctx, "fresh"+id)
	if err != nil || tok.Subject != a.Subject {
		if err != nil {
			return fmt.Errorf("inspect flow %s: %w", id, err)
		}
		// Preserve a failed result. The independent read is diagnostics only.
		var grant ax.Grant
		var token model.Token
		snapshot := l.Store.View(ctx, func(r ax.Reader) error {
			var err error
			grant, err = r.Grant(ctx, ax.GrantID("code"+id))
			if err != nil {
				return err
			}
			token, err = r.Token(ctx, model.Digest("fresh"+id))
			return err
		})
		return fmt.Errorf("inactive flow %s: first=%v last=%v activation=%v issued=%v expiry=%v revoked=%v owner_matches=%t diagnostic=%v", id, first.UTC(), inspected.UTC(), grant.ActivatedAt, token.IssuedAt, token.ExpiresAt, grant.RevokedAt, grant.Subject == a.Subject, snapshot)
	}
	if err := l.RevokeGrant(ctx, "code"+id); err != nil {
		return err
	}
	tok, err = l.InspectAccessToken(ctx, "fresh"+id)
	if err != nil || tok.ID != "" {
		return fmt.Errorf("revoked token: %v", err)
	}
	return nil
}

// Reproduce a wall clock correction between refresh commit and the first
// access read. Use an separate store so the probe cannot affect counts.
func checkClockStep(t *testing.T, s ax.Store, client ax.Client) {
	t.Helper()
	ctx := t.Context()
	l := ledger.Ledger{Store: s, Issuer: soakIssuer}
	activated := time.Date(2026, 12, 31, 3, 42, 14, 557670000, time.UTC)
	now := activated
	l.Now = func() time.Time { return now }
	if _, err := l.SaveClient(ctx, client); err != nil {
		t.Fatal(err)
	}
	a := ax.Access{ClientID: "web", Subject: "alice", Audience: "api", Scopes: []string{"read"}}
	if ok, err := l.ApproveSilent(ctx, "code", "session", nil, a, soakRedirect); err != nil || !ok {
		t.Fatalf("clock approval: %v", err)
	}
	if ok, err := l.PublishWithRefresh(ctx, ledger.RefreshIssue{GrantID: "code", SessionRef: "session", FamilyID: "fam", AccessHash: "at", RefreshHash: "rt", TTL: time.Hour}); err != nil || !ok {
		t.Fatalf("clock exchange: %v", err)
	}
	now = activated.Add(8715 * time.Microsecond)
	if _, ok, err := l.RotateRefresh(ctx, ledger.Rotation{RefreshHash: "rt", NextRefreshHash: "next", AccessHash: "fresh", ClientID: "web", TTL: time.Hour}); err != nil || !ok {
		t.Fatalf("clock rotation: %v", err)
	}
	issued := now
	now = issued.Add(-89 * time.Millisecond)
	l.Now = func() time.Time {
		at := now
		now = issued
		return at
	}
	got, err := l.InspectAccessToken(ctx, "fresh")
	if err != nil || got.Subject != a.Subject {
		t.Fatalf("clock rollback after rotation: active=%t owner_matches=%t err=%v", got.ID != "", got.Subject == a.Subject, err)
	}
}
