package ledger

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/apus-run/authxly/model"
)

// Worker runs maintenance for a single tenant. Construction starts no goroutines.
type Worker struct {
	ledger Ledger
	cfg    model.WorkerConfig
}

// Worker creates an independent scheduler. Use Run or schedule RunOnce yourself.
func (a Ledger) Worker(cfg model.WorkerConfig) (*Worker, error) {
	if a.Store == nil || cfg.Concurrency < 0 || cfg.Concurrency > 32 || cfg.BatchSize < 0 || cfg.BatchSize > 1000 || cfg.Interval < 0 || cfg.MaxBackoff < 0 {
		return nil, model.ErrInvalid
	}
	if err := setRetryDefaults(&cfg.Retry); err != nil {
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
func (w *Worker) process(ctx context.Context, q workerQueue, r *model.WorkReport, schedule *queueSchedule) (error, bool) {
	l, cfg := w.ledger, w.cfg
	b := batch{policy: &cfg.Retry, schedule: schedule, concurrency: cfg.Concurrency}
	limit := cfg.BatchSize
	if schedule != nil && schedule.probing() {
		limit = 1
	}
	var err error
	switch q {
	case sessionQueue:
		r.Sessions, err = l.endBatch(ctx, limit, &b, cfg.EndSession)
	case notificationQueue:
		r.Notifications, err = l.notifyBatch(ctx, limit, &b, cfg.NotifyLogout)
	case eventQueue:
		r.Events, err = l.drainWork(ctx, workEvents, limit, &b, func(c context.Context, item workItem) deliveryResult {
			return deliveryResult{failure: cfg.Deliver(c, item.Event)}
		})
		r.Retried, r.Dead = b.retried, b.dead
	case cleanupQueue:
		r.Removed, err = l.Cleanup(ctx, cfg.BatchSize)
	}
	processed := b.delivered + b.skipped + b.retried + b.dead
	if q == cleanupQueue {
		processed = r.Removed
	}
	r.Backlog = r.Backlog || processed == cfg.BatchSize
	if schedule != nil {
		if err != nil {
			schedule.storageFailures++
		} else {
			schedule.storageFailures = 0
		}
	}
	handled := q == eventQueue && err == nil && len(b.failures) > 0
	if err = errors.Join(err, errors.Join(b.failures...)); err != nil {
		if cfg.OnError == nil && cfg.Observer == nil && ctx.Err() == nil {
			logObserver(slog.Default(), slog.LevelError).Record(ctx, model.Observation{Operation: "worker." + string(q), Outcome: outcome(err), Count: 1})
		}
		return fmt.Errorf("%s: %w", q, err), handled
	}
	return nil, false
}

// RunOnce attempts each enabled queue once, in order. An error in one
// queue does not skip later queues. Counts include only acknowledged work.
func (w *Worker) RunOnce(ctx context.Context) (model.WorkReport, error) {
	var r model.WorkReport
	if w == nil || w.ledger.Store == nil {
		return r, model.ErrInvalid
	}
	start := time.Now()
	var failures []error
	for _, q := range w.queues() {
		if ctx.Err() != nil {
			break
		}
		if err, _ := w.process(ctx, q, &r, nil); err != nil {
			failures = append(failures, err)
		}
	}
	err := errors.Join(append(failures, context.Cause(ctx))...)
	w.observe(ctx, r, start, err)
	return r, err
}

func (w *Worker) observe(ctx context.Context, r model.WorkReport, start time.Time, err error) {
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
				o.Record(ctx, model.Observation{Operation: item.name, Count: item.n, Outcome: "ok"})
			}
		}
		o.Record(ctx, model.Observation{Operation: "worker.run", Outcome: outcome(err), Count: 1, Duration: elapsed})
	}
}

// Run starts one loop per enabled queue and waits for all callbacks to stop.
// Full batches drain immediately until storage fails or a queue trips.
// By default only cancellation stops the worker and Run returns its cause.
func (w *Worker) Run(ctx context.Context) error {
	if w == nil || w.ledger.Store == nil {
		return model.ErrInvalid
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var uncertain []error
	report := func(err error, handled bool) {
		mu.Lock()
		defer mu.Unlock()
		if w.cfg.OnError != nil {
			w.cfg.OnError(err)
			return
		}
		if w.cfg.StopOnError && !handled {
			cancel(err)
			if context.Cause(ctx) == err {
				return
			}
		}
		// A queue can finish a write while another queue or the
		// parent stops Run. Keep uncertain replies at shutdown.
		if ctx.Err() != nil && errors.Is(err, model.ErrCommitUnknown) {
			uncertain = append(uncertain, err)
		}
	}
	for _, q := range w.queues() {
		wg.Go(func() { w.runQueue(ctx, q, report) })
	}
	wg.Wait()
	if len(uncertain) > 0 {
		return errors.Join(append(uncertain, context.Cause(ctx))...)
	}
	return context.Cause(ctx)
}

// Each Run owns independent state for each queue. A positive trip count
// means that the next pass, after the timer, may probe just one job.
type queueSchedule struct {
	consecutive, trips, storageFailures int
}

func (s *queueSchedule) probing() bool { return s.trips > 0 }

// confirmed is called only after the callback outcome is durably recorded.
// A skipped job or an empty poll cannot close an open circuit.
func (s *queueSchedule) confirmed(failed bool) {
	const threshold = 10
	if !failed {
		s.consecutive, s.trips = 0, 0
		return
	}
	s.consecutive++
	if s.consecutive >= threshold {
		s.trips++
	}
}

func (w *Worker) runQueue(ctx context.Context, q workerQueue, report func(error, bool)) {
	var schedule queueSchedule
	for ctx.Err() == nil {
		var r model.WorkReport
		start := time.Now()
		previousTrips := schedule.trips
		err, handled := w.process(ctx, q, &r, &schedule)
		w.observe(ctx, r, start, err)
		if err != nil && (ctx.Err() == nil || errors.Is(err, model.ErrCommitUnknown)) {
			report(err, handled)
		}
		if ctx.Err() != nil {
			return
		}
		delay := w.cfg.Interval
		switch {
		case schedule.trips > previousTrips:
			// A sibling confirmation may fail after the circuit opened.
			delay = backoff(delay, w.cfg.MaxBackoff, max(schedule.trips, schedule.storageFailures))
		case schedule.storageFailures > 0:
			delay = backoff(delay, w.cfg.MaxBackoff, schedule.storageFailures)
		case schedule.probing():
			// Empty or skipped probe. Poll again at the normal interval.
		case previousTrips > 0 || r.Backlog:
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}
