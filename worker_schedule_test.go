package authxly_test

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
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
				if len(calls) == 8 {
					// Finish with a skip so the independent event loop gets a full
					// polling interval to deliver the last failure event.
					return ax.ErrNoLogoutTarget
				}
				return ax.DeliverBackChannelHTTP(ctx, client, "https://rp.example/logout", job.EventID)
			},
			Deliver: func(context.Context, ax.Event) error { return nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- w.Run(ctx) }()
		time.Sleep(9500 * time.Millisecond)
		synctest.Wait()
		stats, err := admin.Outbox().Status(ctx)
		cancel()
		cause := <-done
		// OCC contention can add jitter to each otherwise exact interval.
		if err != nil || cause != context.Canceled || stats.Pending != 0 || len(calls) != 8 {
			t.Fatal(err, cause, stats, calls)
		}
		// One delayed job stays below the circuit threshold. Empty polls
		// retain the idle interval without escalating storage backoff.
		for i := range calls {
			expected := time.Duration(i) * time.Second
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

func workerEvents(t *testing.T, n int) *ax.Admin {
	t.Helper()
	s := memory.New()
	const issuer = "https://op.example"
	admin, err := ax.NewAdmin(issuer, s)
	if err != nil {
		t.Fatal(err)
	}
	c := t.Context()
	if err := s.Update(c, func(tx ax.Tx) error {
		for i := range n {
			if err := tx.AppendEvent(c, ax.Event{ID: fmt.Sprint(i), Kind: ax.EventGrantApproved, Issuer: issuer, OccurredAt: time.Now()}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return admin
}

func startScheduledWorker(t *testing.T, a *ax.Admin, cfg ax.WorkerConfig) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	w, err := a.Worker(cfg)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != context.Canceled {
			t.Error(err)
		}
	})
	synctest.Wait()
}

func TestWorkerIsolatedFailuresDrainFullBatches(t *testing.T) {
	for _, mode := range []string{"one-per-batch", "seeded"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := workerEvents(t, 1000)
				start := time.Now()
				attempts, failed, reports := 0, 0, 0
				rng := rand.New(rand.NewPCG(80, 42))
				startScheduledWorker(t, a, ax.WorkerConfig{
					OnError: func(error) { reports++ },
					Deliver: func(context.Context, ax.Event) error {
						attempts++
						if mode == "one-per-batch" && attempts%100 == 1 || mode == "seeded" && rng.IntN(100) == 0 {
							failed++
							return errors.New("retry")
						}
						return nil
					},
				})
				status, err := a.Outbox().Status(t.Context())
				if err != nil || attempts != 1000 || failed == 0 || reports == 0 || status.Pending != uint64(failed) || time.Since(start) != 0 {
					t.Fatal(attempts, failed, reports, status, time.Since(start), err)
				}
			})
		})
	}
}

func TestWorkerOutageAndRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := workerEvents(t, 100)
		start := time.Now()
		var failed []time.Duration
		var firstOK time.Duration
		delivered := 0
		startScheduledWorker(t, a, ax.WorkerConfig{
			BatchSize: 4, // threshold spans three passes
			Retry:     ax.RetryPolicy{MaxAttempts: 20, MaxDelay: 10 * time.Minute},
			OnError:   func(error) {},
			Deliver: func(context.Context, ax.Event) error {
				if elapsed := time.Since(start); elapsed < 10*time.Minute {
					failed = append(failed, elapsed)
					return errors.New("offline")
				}
				if delivered == 0 {
					firstOK = time.Since(start)
				}
				delivered++
				return nil
			},
		})
		time.Sleep(12 * time.Minute)
		synctest.Wait()
		expected := append(make([]time.Duration, 10), time.Minute, 3*time.Minute, 7*time.Minute)
		if !slices.Equal(failed, expected) || firstOK != 12*time.Minute {
			t.Fatal(failed, firstOK)
		}
		q, err := a.Outbox().Status(t.Context())
		if err != nil || delivered != 100 || q.Pending != 0 || q.Dead != 0 {
			t.Fatal(delivered, q, err)
		}
	})
}

func TestWorkerEmptyProbeKeepsCircuitOpen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := workerEvents(t, 12)
		start := time.Now()
		var calls []time.Duration
		startScheduledWorker(t, a, ax.WorkerConfig{
			BatchSize: 100, Interval: time.Second, Retry: ax.RetryPolicy{MaxAttempts: 1},
			StopOnError: true,
			Deliver: func(context.Context, ax.Event) error {
				calls = append(calls, time.Since(start))
				return errors.New("dead")
			},
		})
		time.Sleep(9 * time.Second) // probes at 1s and 3s, then empty at 7s, 8s and 9s
		synctest.Wait()
		for _, id := range []string{"0", "1"} {
			if err := a.Outbox().Requeue(t.Context(), id); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if len(calls) != 13 || calls[12] != 10*time.Second {
			t.Fatal(calls)
		}
	})
}

func TestWorkerPoisonDoesNotBlockOthers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := workerEvents(t, 25)
		failed, healthy := 0, 0
		startScheduledWorker(t, a, ax.WorkerConfig{
			BatchSize: 2, Interval: time.Second, StopOnError: true,
			Deliver: func(_ context.Context, e ax.Event) error {
				if e.ID == "0" {
					failed++
					return errors.New("poison")
				}
				healthy++
				return nil
			},
		})
		if q, err := a.Outbox().Status(t.Context()); err != nil || q.Pending != 1 || q.Dead != 0 {
			t.Fatal(q, err)
		}
		time.Sleep(15 * time.Second)
		synctest.Wait()
		q, err := a.Outbox().Status(t.Context())
		if err != nil || q.Pending != 0 || q.Dead != 1 || healthy != 24 || failed != 5 {
			t.Fatal(healthy, failed, q, err)
		}
	})
}

func TestWorkerRunOnceIgnoresCircuit(t *testing.T) {
	a := workerEvents(t, 21)
	offline := errors.New("offline")
	w, err := a.Worker(ax.WorkerConfig{Deliver: func(context.Context, ax.Event) error { return offline }})
	if err != nil {
		t.Fatal(err)
	}
	r, err := w.RunOnce(t.Context())
	if !errors.Is(err, offline) || r.Retried != 21 {
		t.Fatal(r, err)
	}
}

type partialCleanup struct{ ax.Store }

func (s partialCleanup) DeleteExpired(context.Context, time.Time, int) (int, error) {
	return 20, ax.ErrCommitUnknown
}

func TestWorkerReportsPartialCleanup(t *testing.T) {
	counts := map[string]int{}
	observe := ax.Observer(func(_ context.Context, o ax.Observation) { counts[o.Operation] += o.Count })
	a, _ := ax.NewAdmin("https://op.example", observe.Store(partialCleanup{memory.New()}))
	w, err := a.Worker(ax.WorkerConfig{Observer: observe})
	if err != nil {
		t.Fatal(err)
	}
	r, err := w.RunOnce(t.Context())
	if !errors.Is(err, ax.ErrCommitUnknown) || r.Removed != 20 || r.Backlog || counts["store.delete_expired"] != 20 || counts["cleanup.remove"] != 20 {
		t.Fatal(r, counts, err)
	}
}

// LogoutPending runs in a View after Claim. An internal read failure must
// stop this pass without moving the job to the tail as a callback retry.
type pendingReadFailure struct {
	ax.Store
	views int
	fault error
}

func (s *pendingReadFailure) View(c context.Context, fn func(ax.Reader) error) error {
	s.views++
	if s.views == 2 {
		return s.fault
	}
	return s.Store.View(c, fn)
}

func TestWorkerSessionReadErrorIsStorageFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &pendingReadFailure{Store: memory.New(), fault: errors.New("pending read")}
		a, _ := ax.NewAdmin("https://op.example", s)
		for _, ref := range []ax.SessionRef{"first", "second"} {
			if err := a.RevokeSession(t.Context(), ref); err != nil {
				t.Fatal(err)
			}
		}
		var ended []ax.SessionRef
		w, err := a.Worker(ax.WorkerConfig{StopOnError: true, EndSession: func(_ context.Context, ref ax.SessionRef) error {
			ended = append(ended, ref)
			return nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Run(t.Context()); !errors.Is(err, s.fault) || len(ended) != 0 {
			t.Fatal(err, ended)
		}
		// The failed claim is leased. Later work is still eligible.
		r, err := w.RunOnce(t.Context())
		if err != nil || r.Sessions != 1 || !slices.Equal(ended, []ax.SessionRef{"second"}) {
			t.Fatal(r, ended, err)
		}
		time.Sleep(30 * time.Second)
		r, err = w.RunOnce(t.Context())
		if err != nil || r.Sessions != 1 || !slices.Equal(ended, []ax.SessionRef{"second", "first"}) {
			t.Fatal(r, ended, err)
		}
	})
}

func TestWorkerSkippedProbeDoesNotCloseCircuit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := ledger.Ledger{Store: memory.New(), Issuer: "https://op.example"}
		a, _ := ax.NewAdmin(l.Issuer, l.Store)
		for i := range 13 {
			ref := fmt.Sprint(i)
			seedGrant(t, t.Context(), l, "req"+ref, "code"+ref, ref, "alice", "app", time.Now())
			if err := a.RevokeSession(t.Context(), ax.SessionRef(ref)); err != nil {
				t.Fatal(err)
			}
		}
		start := time.Now()
		var calls []time.Duration
		startScheduledWorker(t, a, ax.WorkerConfig{
			Interval: time.Second, OnError: func(error) {},
			NotifyLogout: func(context.Context, ax.LogoutJob) error {
				calls = append(calls, time.Since(start))
				switch {
				case len(calls) <= 10:
					return errors.New("offline")
				case len(calls) == 11:
					return ax.ErrNoLogoutTarget
				default:
					return nil
				}
			},
		})
		time.Sleep(2 * time.Second)
		synctest.Wait()
		// Ten original failures, one skip, then one successful probe and
		// immediate delivery of the last job and all ten scheduled retries.
		if len(calls) != 23 || calls[10] != time.Second || calls[11] != 2*time.Second || calls[22] != 2*time.Second {
			t.Fatal(calls)
		}
	})
}

func TestWorkerCallbackCommitUnknown(t *testing.T) {
	for _, kind := range []string{"notification", "event"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := ledger.Ledger{Store: memory.New(), Issuer: "https://op.example"}
				a, err := ax.NewAdmin(l.Issuer, l.Store)
				if err != nil {
					t.Fatal(err)
				}
				seedGrant(t, t.Context(), l, "req", "code", "ref", "alice", "app", time.Now())
				if err := a.RevokeSession(t.Context(), "ref"); err != nil {
					t.Fatal(err)
				}
				calls := 0
				cfg := ax.WorkerConfig{Retry: ax.RetryPolicy{MaxAttempts: 1}}
				if kind == "notification" {
					cfg.NotifyLogout = func(context.Context, ax.LogoutJob) error {
						calls++
						return errors.Join(ax.ErrNoLogoutTarget, ax.ErrCommitUnknown)
					}
				} else {
					a = workerEvents(t, 2)
					cfg.Deliver = func(context.Context, ax.Event) error { calls++; return ax.ErrCommitUnknown }
				}
				w, err := a.Worker(cfg)
				if err != nil {
					t.Fatal(err)
				}
				r, err := w.RunOnce(t.Context())
				if !errors.Is(err, ax.ErrCommitUnknown) || calls != 1 || r.Dead != 0 || r.Retried != 0 || r.Notifications.Skipped != 0 || r.Notifications.Failed != 0 {
					t.Fatal(r, calls, err)
				}
				time.Sleep(30 * time.Second)
				r, err = w.RunOnce(t.Context())
				if !errors.Is(err, ax.ErrCommitUnknown) || calls != 2 {
					t.Fatal(r, calls, err)
				}
			})
		})
	}
}

type slowLogoutRead struct{ ax.Store }

func (s slowLogoutRead) View(c context.Context, fn func(ax.Reader) error) error {
	err := s.Store.View(c, fn)
	if _, ok := c.Deadline(); ok {
		<-c.Done()
	}
	return err
}

func TestWorkerLogoutReadExhaustsBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, err := ax.NewAdmin("https://op.example", slowLogoutRead{memory.New()})
		if err != nil {
			t.Fatal(err)
		}
		if err := a.RevokeSession(t.Context(), "ref"); err != nil {
			t.Fatal(err)
		}
		calls := 0
		w, err := a.Worker(ax.WorkerConfig{EndSession: func(context.Context, ax.SessionRef) error { calls++; return nil }})
		if err != nil {
			t.Fatal(err)
		}
		r, err := w.RunOnce(t.Context())
		if calls != 0 || r.Sessions != 0 || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(calls, r, err)
		}
	})
}
