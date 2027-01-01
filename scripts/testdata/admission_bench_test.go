package protocol_test

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/exchangegate"
	"github.com/apus-run/authxly/storage/kv"
)

// Block the first admitted caller before taking a real connection. Lose one
// reply after a successful commit to check the logical request is never replayed.
type admissionBackend struct {
	kv.Backend
	ready, release chan struct{}
	calls          atomic.Int64
}

func (s *admissionBackend) Update(ctx context.Context, ns string, fn func(kv.Tx) error) error {
	n := s.calls.Add(1)
	if n == 1 {
		close(s.ready)
		<-s.release
		return nil
	}
	if err := s.Backend.Update(ctx, ns, fn); err != nil {
		return err
	}
	if n == 3 {
		return ax.ErrCommitUnknown
	}
	return nil
}

func BenchmarkAdmissionFaults(b *testing.B) {
	protocolStores(b, func(b *testing.B, db string) {
		if b.N < 2 {
			return
		}
		ctx := b.Context()
		l := processLedger(backend(b, db), "", time.Now())
		w := seedWriters(b, l, "exchange", "B4", 1)[0]
		before := queueSize(b, l)
		driver := &admissionBackend{Backend: kv.BenchmarkBackend(l.Store.(kv.Source)), ready: make(chan struct{}), release: make(chan struct{})}
		s, err := kv.New(driver)
		if err != nil {
			b.Fatal(err)
		}
		l.Store = s
		held := make(chan error, 1)
		go func() { held <- s.Update(exchangegate.WithSubject(ctx, "0"), func(ax.Tx) error { return nil }) }()
		<-driver.ready
		var release sync.Once
		unlock := func() { release.Do(func() { close(driver.release) }) }
		defer unlock()
		var canceled, timeout, seq atomic.Int64
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				deadline := seq.Add(1)%2 == 0
				var c context.Context
				var cancel context.CancelFunc
				var timer *time.Timer
				expected := context.Canceled
				if deadline {
					c, cancel = context.WithTimeout(ctx, time.Millisecond)
					expected = context.DeadlineExceeded
				} else {
					c, cancel = context.WithCancel(ctx)
					timer = time.AfterFunc(time.Millisecond, cancel)
				}
				ok, err := w.issue(c, l, "exchange", "never")
				if timer != nil {
					timer.Stop()
				}
				cancel()
				if ok || !errors.Is(err, expected) {
					b.Errorf("unexpected outcome %v %v", ok, err)
					return
				}
				if deadline {
					timeout.Add(1)
				} else {
					canceled.Add(1)
				}
			}
		})
		b.StopTimer()
		if driver.calls.Load() != 1 || canceled.Load()+timeout.Load() != int64(b.N) {
			b.Fatal("queued request reached backend")
		}
		if b.N >= 2*runtime.GOMAXPROCS(0) && min(canceled.Load(), timeout.Load()) == 0 {
			b.Fatal("missing failure class")
		}
		verifyExchange(b, l, "never", false, w)
		// A valid caller reaching the internal wait bound uses the original path once.
		start := time.Now()
		if ok, err := w.issue(ctx, l, "exchange", "fallback"); err != nil || !ok || driver.calls.Load() != 2 {
			b.Fatal("fallback", ok, err)
		}
		b.ReportMetric(time.Since(start).Seconds(), "fallback-s")
		unlock()
		if err := <-held; err != nil {
			b.Fatal(err)
		}
		if ok, err := w.issue(ctx, l, "exchange", "unknown"); ok || !errors.Is(err, ax.ErrCommitUnknown) || driver.calls.Load() != 3 {
			b.Fatal("unknown", ok, err)
		}
		if ok, err := w.issue(ctx, l, "exchange", "next"); !ok || err != nil || driver.calls.Load() != 4 {
			b.Fatal("release", ok, err)
		}
		for _, id := range []string{"fallback", "unknown", "next"} {
			verifyExchange(b, l, id, true, w)
		}
		if queueSize(b, l) != before+3 {
			b.Fatal("unexpected event delta")
		}
		b.ReportMetric(float64(canceled.Load()), "canceled")
		b.ReportMetric(float64(timeout.Load()), "timeouts")
		b.ReportMetric(float64(b.N), "no-callback")
		b.ReportMetric(1, "unknown")
		b.ReportMetric(1, "fallback")
	})
}
