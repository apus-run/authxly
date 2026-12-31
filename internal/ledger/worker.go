package ledger

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// WorkerConfig enables each delivery queue by supplying its callback.
// Cleanup always runs. Callbacks must be idempotent and honor cancellation.
// Run may invoke callbacks for different queues concurrently.
type WorkerConfig struct {
	Observer     func(context.Context, Observation)
	Interval     time.Duration // idle interval and base delay, default one minute
	MaxBackoff   time.Duration // caps every failure delay, default five minutes
	BatchSize    int           // per queue, default 100, maximum 1000
	EndSession   EndSession
	NotifyLogout NotifyLogout
	Deliver      Deliver
	Retry        RetryPolicy
	// OnError receives serialized failure notifications from Run.
	OnError func(error)
	// StopOnError restores the former exit behavior for unhandled failures.
	// OnError and successfully recorded outbox retries still allow Run to continue.
	StopOnError bool
}

// Worker runs maintenance for a single tenant. Construction starts no goroutines.
type Worker struct {
	ledger Ledger
	cfg    WorkerConfig
}

// Worker creates an independent scheduler. Use Run or schedule RunOnce yourself.
func (a Ledger) Worker(cfg WorkerConfig) (*Worker, error) {
	if a.Store == nil || cfg.BatchSize < 0 || cfg.BatchSize > 1000 || cfg.Interval < 0 || cfg.MaxBackoff < 0 {
		return nil, ErrInvalid
	}
	if err := cfg.Retry.defaults(); err != nil {
		return nil, err
	}
	if cfg.BatchSize == 0 {
		cfg.BatchSize = 100
	}
	if cfg.Interval == 0 {
		cfg.Interval = time.Minute
	}
	if cfg.MaxBackoff == 0 {
		cfg.MaxBackoff = 5 * time.Minute
	}
	return &Worker{ledger: a, cfg: cfg}, nil
}

type WorkReport struct {
	Sessions      int
	Notifications LogoutDeliveryReport
	Events        int
	Retried, Dead int
	Removed       int
	// Backlog means at least one queue completed a full batch of attempts.
	// Deferred entries scanned without a delivery do not count.
	Backlog bool
}

type workerQueue string

const (
	sessionQueue      workerQueue = "sessions"
	notificationQueue workerQueue = "notifications"
	eventQueue        workerQueue = "events"
	cleanupQueue      workerQueue = "cleanup"
)

func (w *Worker) queues() []workerQueue {
	var queues []workerQueue
	if w.cfg.EndSession != nil {
		queues = append(queues, sessionQueue)
	}
	if w.cfg.NotifyLogout != nil {
		queues = append(queues, notificationQueue)
	}
	if w.cfg.Deliver != nil {
		queues = append(queues, eventQueue)
	}
	return append(queues, cleanupQueue)
}

// process runs one bounded queue pass. The boolean identifies callback errors
// already committed as outbox retries or dead letters, for StopOnError.
func (w *Worker) process(ctx context.Context, q workerQueue, r *WorkReport) (error, bool) {
	l, cfg := w.ledger, w.cfg
	b := batch{policy: &cfg.Retry}
	var err error
	switch q {
	case sessionQueue:
		r.Sessions, err = l.endBatch(ctx, cfg.BatchSize, &b, cfg.EndSession)
	case notificationQueue:
		r.Notifications, err = l.notifyBatch(ctx, cfg.BatchSize, &b, cfg.NotifyLogout)
	case eventQueue:
		r.Events, err = l.drainWork(ctx, workEvents, cfg.BatchSize, &b, func(c context.Context, item workItem) error { return cfg.Deliver(c, item.Event) })
		r.Retried, r.Dead = b.retried, b.dead
	case cleanupQueue:
		r.Removed, err = l.Cleanup(ctx, cfg.BatchSize)
	}
	processed := b.delivered + b.skipped + b.retried + b.dead
	if q == cleanupQueue {
		processed = r.Removed
	}
	r.Backlog = r.Backlog || processed == cfg.BatchSize
	handled := q == eventQueue && err == nil && len(b.failures) > 0
	if err = errors.Join(err, errors.Join(b.failures...)); err != nil {
		if cfg.OnError == nil && cfg.Observer == nil && ctx.Err() == nil {
			logObserver(slog.Default(), slog.LevelError).Record(ctx, Observation{Operation: "worker." + string(q), Outcome: outcome(err), Count: 1})
		}
		return fmt.Errorf("%s: %w", q, err), handled
	}
	return nil, false
}

// RunOnce attempts each enabled queue once, in order. An error in one
// queue does not skip later queues. Counts include only acknowledged work.
func (w *Worker) RunOnce(ctx context.Context) (WorkReport, error) {
	var r WorkReport
	if w == nil || w.ledger.Store == nil {
		return r, ErrInvalid
	}
	start := time.Now()
	var failures []error
	for _, q := range w.queues() {
		if ctx.Err() != nil {
			break
		}
		if err, _ := w.process(ctx, q, &r); err != nil {
			failures = append(failures, err)
		}
	}
	err := errors.Join(append(failures, context.Cause(ctx))...)
	w.observe(ctx, r, start, err)
	return r, err
}

func (w *Worker) observe(ctx context.Context, r WorkReport, start time.Time, err error) {
	if o := Observer(w.cfg.Observer); o != nil {
		elapsed := time.Since(start)
		for _, item := range []struct {
			name string
			n    int
		}{
			{"outbox.deliver", r.Events}, {"outbox.retry", r.Retried}, {"outbox.dead", r.Dead},
			{"logout.end", r.Sessions}, {"logout.deliver", r.Notifications.Delivered}, {"logout.skip", r.Notifications.Skipped}, {"logout.retry", r.Notifications.Failed}, {"cleanup.remove", r.Removed},
		} {
			if item.n > 0 {
				o.Record(ctx, Observation{Operation: item.name, Count: item.n, Outcome: "ok"})
			}
		}
		o.Record(ctx, Observation{Operation: "worker.run", Outcome: outcome(err), Count: 1, Duration: elapsed})
	}
}

// Run starts one loop per enabled queue and waits for all callbacks to stop.
// Full, successful batches drain immediately. Each queue backs off separately.
// By default only cancellation stops the worker and Run returns its cause.
func (w *Worker) Run(ctx context.Context) error {
	if w == nil || w.ledger.Store == nil {
		return ErrInvalid
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var wg sync.WaitGroup
	var mu sync.Mutex
	report := func(err error, handled bool) {
		if w.cfg.OnError != nil {
			mu.Lock()
			defer mu.Unlock()
			w.cfg.OnError(err)
		} else if w.cfg.StopOnError && !handled {
			cancel(err)
		}
	}
	for _, q := range w.queues() {
		wg.Go(func() { w.runQueue(ctx, q, report) })
	}
	wg.Wait()
	return context.Cause(ctx)
}

// The timer and failure count belong to one queue in one invocation of Run.
func (w *Worker) runQueue(ctx context.Context, q workerQueue, report func(error, bool)) {
	failures := 0
	for ctx.Err() == nil {
		var r WorkReport
		start := time.Now()
		err, handled := w.process(ctx, q, &r)
		w.observe(ctx, r, start, err)
		if ctx.Err() != nil {
			return
		}
		delay := w.cfg.Interval
		if err != nil {
			report(err, handled)
			failures++
			delay = backoff(delay, w.cfg.MaxBackoff, failures)
		} else {
			failures = 0
			if r.Backlog {
				continue
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}
