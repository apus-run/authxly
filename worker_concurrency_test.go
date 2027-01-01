package authxly_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/memory"
	port "github.com/apus-run/authxly/store"
)

func TestWorkerConcurrency(t *testing.T) {
	for _, n := range []int{-1, 0, 1, 2, 16, 32, 33} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := workerEvents(t, 43)
				var active, peak int
				var mu sync.Mutex
				w, err := a.Worker(ax.WorkerConfig{Concurrency: n, BatchSize: 37, Deliver: func(ctx context.Context, e ax.Event) error {
					mu.Lock()
					active++
					peak = max(peak, active)
					mu.Unlock()
					time.Sleep(50 * time.Millisecond)
					mu.Lock()
					active--
					mu.Unlock()
					return nil
				}})
				if n < 0 || n > 32 {
					if !errors.Is(err, ax.ErrInvalid) {
						t.Fatal(err)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				r, err := w.RunOnce(t.Context())
				if err != nil || r.Events != 37 || !r.Backlog || peak != max(n, 1) || active != 0 {
					t.Fatal(r, err, peak, active)
				}
				peak = 0
				r, err = w.RunOnce(t.Context())
				if err != nil || r.Events != 6 || r.Backlog || peak != min(max(n, 1), 6) {
					t.Fatal(r, err, peak)
				}
			})
		})
	}
}

func TestWorkerConfirmsBeforeSlowSibling(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := workerEvents(t, 2)
		release := make(chan struct{})
		w, err := a.Worker(ax.WorkerConfig{Concurrency: 2, Deliver: func(_ context.Context, e ax.Event) error {
			if e.ID == "0" {
				<-release
			}
			return nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { _, err := w.RunOnce(t.Context()); done <- err }()
		synctest.Wait()
		q, err := a.Outbox().Status(t.Context())
		close(release)
		if got := <-done; got != nil || err != nil || q.Pending != 1 {
			t.Fatal(got, q, err)
		}
	})
}

func TestWorkerConcurrentCircuit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := workerEvents(t, 60)
		var calls atomic.Int32
		startScheduledWorker(t, a, ax.WorkerConfig{Concurrency: 4, Interval: time.Minute, OnError: func(error) {}, Deliver: func(c context.Context, e ax.Event) error {
			calls.Add(1)
			switch e.ID {
			case "10", "11":
				time.Sleep(time.Second)
				return nil
			default:
				return errors.New("down")
			}
		}})
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if n := calls.Load(); n != 12 {
			t.Fatal("unexpected group size or sibling closed circuit", n)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if n := calls.Load(); n != 13 {
			t.Fatal("probe was not single", n)
		}
	})
}

// Simulate slow claim publication and lost replies outside the committed
// transaction. A slow first acknowledgement can consume a sibling lease.
type deliveryStore struct {
	ax.Store
	claimDelay, ackDelay time.Duration
	failClaim, failAck   bool
}

type deliveryTx struct {
	ax.Tx
	claimed, acked bool
}

func (tx *deliveryTx) Claim(c context.Context, q port.Claim) ([]port.Job, error) {
	jobs, err := tx.Tx.Claim(c, q)
	tx.claimed = len(jobs) > 0
	return jobs, err
}
func (tx *deliveryTx) Ack(c context.Context, j port.Job, at time.Time) error {
	tx.acked = true
	return tx.Tx.Ack(c, j, at)
}
func (s *deliveryStore) Update(c context.Context, fn func(ax.Tx) error) error {
	var tx *deliveryTx
	err := s.Store.Update(c, func(t ax.Tx) error { tx = &deliveryTx{Tx: t}; return fn(tx) })
	if err != nil {
		return err
	}
	if tx.claimed {
		time.Sleep(s.claimDelay)
	}
	if tx.acked {
		time.Sleep(s.ackDelay)
	}
	if tx.claimed && s.failClaim || tx.acked && s.failAck {
		return ax.ErrCommitUnknown
	}
	return nil
}

func deliveryAdmin(t *testing.T, s *deliveryStore) *ax.Admin {
	t.Helper()
	s.Store = memory.New()
	c := t.Context()
	const issuer = "https://op.example"
	if err := s.Update(c, func(tx ax.Tx) error {
		for i := range 2 {
			if err := tx.AppendEvent(c, ax.Event{Issuer: issuer, ID: fmt.Sprint(i), Kind: ax.EventGrantApproved, OccurredAt: time.Now()}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	a, err := ax.NewAdmin(issuer, s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestWorkerLeaseBudget(t *testing.T) {
	for _, delay := range []time.Duration{8 * time.Second, 25 * time.Second} {
		synctest.Test(t, func(t *testing.T) {
			a := deliveryAdmin(t, &deliveryStore{claimDelay: delay})
			var calls atomic.Int32
			w, err := a.Worker(ax.WorkerConfig{Concurrency: 2, Deliver: func(c context.Context, _ ax.Event) error {
				calls.Add(1)
				until, ok := c.Deadline()
				if !ok || time.Until(until) != 25*time.Second-delay {
					t.Errorf("remaining budget: %s", time.Until(until))
				}
				return nil
			}})
			if err != nil {
				t.Fatal(err)
			}
			r, err := w.RunOnce(t.Context())
			if delay == 25*time.Second {
				if !errors.Is(err, ax.ErrConflict) || calls.Load() != 0 || r.Events != 0 {
					t.Fatal(err, calls.Load(), r)
				}
			} else if err != nil || calls.Load() != 2 || r.Events != 2 {
				t.Fatal(err, calls.Load(), r)
			}
		})
	}
}

func TestWorkerUnknownCommitCancelsSiblings(t *testing.T) {
	for _, claim := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			a := deliveryAdmin(t, &deliveryStore{failClaim: claim, failAck: !claim})
			started, stopped := make(chan struct{}), make(chan struct{})
			var calls atomic.Int32
			w, err := a.Worker(ax.WorkerConfig{Concurrency: 2, Deliver: func(c context.Context, e ax.Event) error {
				calls.Add(1)
				if e.ID == "0" {
					<-started
					return nil
				}
				close(started)
				<-c.Done()
				close(stopped)
				return c.Err()
			}})
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			r, err := w.RunOnce(t.Context())
			if !errors.Is(err, ax.ErrCommitUnknown) || r.Events != 0 || time.Since(start) != 0 {
				t.Fatal(r, err)
			}
			if claim {
				if calls.Load() != 0 {
					t.Fatal("callback before confirmed claim")
				}
			} else {
				select {
				case <-stopped:
				default:
					t.Fatal("returned with callback still running")
				}
				if calls.Load() != 2 {
					t.Fatal("replayed callback")
				}
			}
		})
	}
}

func TestWorkerExpiredAckAndRedelivery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &deliveryStore{}
		a := deliveryAdmin(t, s)
		var attempts atomic.Int32
		slow := true
		w, err := a.Worker(ax.WorkerConfig{Concurrency: 2, Deliver: func(c context.Context, e ax.Event) error {
			if err := ax.UpdateOnce(c, s, "consume/"+e.ID, func(tx ax.Tx) error {
				key := "effect/" + e.ID
				if _, err := tx.State().Get(c, key); !errors.Is(err, ax.ErrNotFound) {
					return errors.New("business effect repeated")
				}
				return tx.StateTx().Set(c, key, []byte("once"))
			}); err != nil {
				return err
			}
			attempts.Add(1)
			if slow {
				time.Sleep(31 * time.Second)
			}
			return nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		r, err := w.RunOnce(t.Context())
		if !errors.Is(err, ax.ErrConflict) || r.Events != 0 {
			t.Fatal(r, err)
		}
		slow = false
		r, err = w.RunOnce(t.Context())
		if err != nil || r.Events != 2 || attempts.Load() != 4 {
			t.Fatal(r, err, attempts.Load())
		}
		for _, id := range []string{"0", "1"} {
			if err := ax.UpdateOnce(t.Context(), s, "consume/"+id, func(tx ax.Tx) error { return errors.New("missing receipt") }); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func TestWorkerSlowConfirmation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &deliveryStore{ackDelay: 31 * time.Second}
		a := deliveryAdmin(t, s)
		w, err := a.Worker(ax.WorkerConfig{Concurrency: 2, Deliver: func(context.Context, ax.Event) error { return nil }})
		if err != nil {
			t.Fatal(err)
		}
		r, err := w.RunOnce(t.Context())
		if r.Events != 1 || !errors.Is(err, ax.ErrConflict) {
			t.Fatal(r, err)
		}
		s.ackDelay = 0
		r, err = w.RunOnce(t.Context())
		if r.Events != 1 || err != nil {
			t.Fatal(r, err)
		}
	})
}

func TestWorkerCancelGroup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := workerEvents(t, 10)
		c, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		var stopped atomic.Int32
		w, err := a.Worker(ax.WorkerConfig{Concurrency: 4, Deliver: func(ctx context.Context, _ ax.Event) error {
			end, ok := ctx.Deadline()
			if !ok || time.Until(end) != time.Second {
				t.Error("lost parent deadline")
			}
			<-ctx.Done()
			time.Sleep(time.Second)
			stopped.Add(1)
			return ctx.Err()
		}})
		if err != nil {
			t.Fatal(err)
		}
		r, err := w.RunOnce(c)
		if !errors.Is(err, context.DeadlineExceeded) || r.Events != 0 || stopped.Load() != 4 {
			t.Fatal(r, err, stopped.Load())
		}
		status, err := a.Outbox().Status(t.Context())
		if err != nil || status.Pending != 10 {
			t.Fatal(status, err)
		}
	})
}

func BenchmarkWorkerConcurrent(b *testing.B) {
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		s := memory.New()
		a, err := ax.NewAdmin("https://op.example", s)
		if err != nil {
			b.Fatal(err)
		}
		c := b.Context()
		if err := s.Update(c, func(tx ax.Tx) error {
			for j := range 320 {
				if err := tx.AppendEvent(c, ax.Event{Issuer: "https://op.example", ID: fmt.Sprint(j), Kind: ax.EventGrantApproved, OccurredAt: time.Now()}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			b.Fatal(err)
		}
		w, err := a.Worker(ax.WorkerConfig{BatchSize: 320, Concurrency: 16, Deliver: func(context.Context, ax.Event) error { time.Sleep(50 * time.Millisecond); return nil }})
		if err != nil {
			b.Fatal(err)
		}
		b.StartTimer()
		r, err := w.RunOnce(c)
		if err != nil || r.Events != 320 {
			b.Fatal(r, err)
		}
	}
	b.ReportMetric(float64(b.N*320)/b.Elapsed().Seconds(), "confirmed/s")
}

// The first EndSession commits but its reply is lost while the other job
// fails to acknowledge. Cancellation must not hide the first transaction.
type logoutReplyStore struct {
	ax.Store
	armed     atomic.Bool
	committed chan struct{}
	ackError  error
}

func (s *logoutReplyStore) Update(ctx context.Context, fn func(ax.Tx) error) error {
	if s.armed.CompareAndSwap(true, false) {
		if err := s.Store.Update(ctx, fn); err != nil {
			return err
		}
		close(s.committed)
		<-ctx.Done()
		return errors.Join(ax.ErrCommitUnknown, ctx.Err())
	}
	select {
	case <-s.committed:
		return s.ackError
	default:
		return s.Store.Update(ctx, fn)
	}
}

func TestWorkerConcurrentLogoutErrors(t *testing.T) {
	for _, mode := range []string{"once", "onError", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				s := &logoutReplyStore{Store: memory.New(), committed: make(chan struct{}), ackError: errors.New("ack failed")}
				a, err := ax.NewAdmin("https://op.example", s)
				if err != nil {
					t.Fatal(err)
				}
				for _, ref := range []ax.SessionRef{"lost", "failed"} {
					if err := a.RevokeSession(ctx, ref); err != nil {
						t.Fatal(err)
					}
				}
				callbackErr := errors.New("host failed")
				cfg := ax.WorkerConfig{Concurrency: 2, EndSession: func(c context.Context, ref ax.SessionRef) error {
					if ref == "lost" {
						s.armed.Store(true)
						return nil
					}
					<-s.committed
					if mode == "cancel" {
						cancel()
					}
					return callbackErr
				}}
				var reported error
				if mode == "onError" {
					cfg.OnError = func(err error) { reported = err; cancel() }
				}
				w, err := a.Worker(cfg)
				if err != nil {
					t.Fatal(err)
				}
				if mode == "once" {
					r, e := w.RunOnce(ctx)
					if r.Sessions != 0 {
						t.Fatal(r)
					}
					reported = e
				} else {
					err = w.Run(ctx)
					if !errors.Is(err, context.Canceled) {
						t.Fatal(err)
					}
					if mode == "cancel" {
						reported = err
					}
				}
				if !errors.Is(reported, ax.ErrCommitUnknown) || !errors.Is(reported, callbackErr) || mode != "cancel" && !errors.Is(reported, s.ackError) {
					t.Fatalf("incomplete errors: %v", reported)
				}
			})
		})
	}
}
