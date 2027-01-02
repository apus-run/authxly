package authxly_test

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/storage/memory"
)

func TestWorkerLogoutRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		l := ledger.Ledger{Store: memory.New(), Issuer: "https://id.example"}
		a, _ := ax.NewAdmin(l.Issuer, l.Store)
		for _, ref := range []string{"slow", "ready"} {
			seedGrant(t, ctx, l, "req-"+ref, "code-"+ref, ref, "alice", "web", time.Now())
			if err := l.RevokeSession(ctx, ref); err != nil {
				t.Fatal(err)
			}
		}
		offline := errors.New("offline")
		attempts := map[string]int{}
		run := func(want int) {
			t.Helper()
			before := attempts["end-slow"]
			call := func(key, ref string) error {
				attempts[key+ref]++
				if ref == "slow" && attempts[key+ref] < 3 {
					return offline
				}
				return nil
			}
			w, err := a.Worker(ax.WorkerConfig{
				Retry:        ax.RetryPolicy{MaxAttempts: 1, InitialDelay: 2 * time.Second, MaxDelay: 3 * time.Second},
				EndSession:   func(_ context.Context, ref ax.SessionRef) error { return call("end-", string(ref)) },
				NotifyLogout: func(_ context.Context, j ax.LogoutJob) error { return call("notify-", string(j.SessionRef)) },
			})
			if err != nil {
				t.Fatal(err)
			}
			report, err := w.RunOnce(ctx)
			if errors.Is(err, offline) != (want > before && want < 3) || attempts["end-slow"] != want || attempts["notify-slow"] != want || attempts["end-ready"] != 1 || attempts["notify-ready"] != 1 {
				t.Fatalf("attempts %v, want slow=%d, report=%+v err=%v", attempts, want, report, err)
			}
		}
		run(1)
		time.Sleep(time.Second)
		run(1)
		time.Sleep(time.Second)
		run(2)
		time.Sleep(3*time.Second - time.Nanosecond)
		run(2)
		time.Sleep(time.Nanosecond)
		run(3)
		if stats, err := a.Outbox().Status(ctx); err != nil || stats.Dead != 0 {
			t.Fatal(stats, err)
		}
		if pending, err := a.LogoutPending(ctx, "slow"); err != nil || pending {
			t.Fatal(pending, err)
		}
		if n, err := l.PendingLogoutJobs(ctx); err != nil || n != 0 {
			t.Fatal(n, err)
		}
	})
}
