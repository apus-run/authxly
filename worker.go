package authxly

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// WorkerConfig enables each delivery queue by supplying its callback.
// Cleanup always runs. Callbacks must be idempotent and honor cancellation.
type WorkerConfig struct {
	Interval     time.Duration // default one minute
	BatchSize    int           // per queue, default 100, maximum 1000
	EndSession   EndSession
	NotifyLogout NotifyLogout
	Deliver      Deliver
	Retry        RetryPolicy
	// OnError handles failed passes in Run. If nil, Run returns the error.
	OnError func(error)
}

// Worker runs maintenance for a single tenant. Construction starts no goroutines.
type Worker struct {
	ledger Ledger
	cfg    WorkerConfig
}

// Worker creates an independent scheduler. Use Run or schedule RunOnce yourself.
func (a *Admin) Worker(cfg WorkerConfig) (*Worker, error) {
	if a == nil || a.ledger.Store == nil || cfg.BatchSize < 0 || cfg.BatchSize > 1000 || cfg.Interval < 0 {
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
	return &Worker{ledger: a.ledger, cfg: cfg}, nil
}

type WorkReport struct {
	Sessions      int
	Notifications LogoutDeliveryReport
	Events        int
	Retried, Dead int
	Removed       int
}

// RunOnce attempts every enabled queue once. Independent queues still make
// progress after a failure. Counts include only acknowledged work.
func (w *Worker) RunOnce(ctx context.Context) (WorkReport, error) {
	var report WorkReport
	if w == nil || w.ledger.Store == nil {
		return report, ErrInvalid
	}
	l, cfg := w.ledger, w.cfg
	var failures []error
	record := func(task string, err error) {
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", task, err))
		}
	}
	var err error
	if cfg.EndSession != nil && ctx.Err() == nil {
		report.Sessions, err = l.RetryLogouts(ctx, cfg.BatchSize, cfg.EndSession)
		record("end sessions", err)
	}
	if cfg.NotifyLogout != nil && ctx.Err() == nil {
		report.Notifications, err = l.DeliverLogoutJobs(ctx, cfg.BatchSize, cfg.NotifyLogout)
		record("notify clients", err)
		if n := report.Notifications.Failed; n > 0 {
			record("notify clients", fmt.Errorf("%d deliveries requeued", n))
		}
	}
	if cfg.Deliver != nil && ctx.Err() == nil {
		attempt := batch{policy: &cfg.Retry}
		report.Events, err = l.drainWork(ctx, workEvents, cfg.BatchSize, &attempt, func(c context.Context, w workItem) error { return cfg.Deliver(c, w.Event) })
		report.Retried, report.Dead = attempt.retried, attempt.dead
		record("deliver events", err)
	}
	if ctx.Err() == nil {
		report.Removed, err = l.Cleanup(ctx, cfg.BatchSize)
		record("cleanup", err)
	}
	if cause := context.Cause(ctx); cause != nil {
		failures = append(failures, cause)
	}
	return report, errors.Join(failures...)
}

// Run performs a pass immediately, then waits Interval after each pass.
// It never overlaps its own passes and returns the cancellation cause on shutdown.
func (w *Worker) Run(ctx context.Context) error {
	if w == nil || w.ledger.Store == nil {
		return ErrInvalid
	}
	for {
		_, err := w.RunOnce(ctx)
		if cause := context.Cause(ctx); cause != nil {
			return cause
		}
		if err != nil {
			if w.cfg.OnError == nil {
				return err
			}
			w.cfg.OnError(err)
		}
		timer := time.NewTimer(w.cfg.Interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return context.Cause(ctx)
		case <-timer.C:
		}
	}
}
