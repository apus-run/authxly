package ledger

import (
	"context"
	"log/slog"
	"time"

	"github.com/apus-run/authxly/model"
	"github.com/apus-run/authxly/store"
)

const workDead = "dead"

const recordingKey = "settings/event-recording"

// SetEventRecording controls new outbox entries for this entire store
// partition. Existing events and required logout work are unaffected.
func (a Ledger) SetEventRecording(ctx context.Context, enabled bool) error {
	return a.Store.Update(ctx, func(tx store.Tx) error {
		if enabled {
			return tx.StateTx().Delete(ctx, recordingKey)
		}
		return put(ctx, tx, recordingKey, false)
	})
}

func setRetryDefaults(p *model.RetryPolicy) error {
	if p.MaxAttempts == 0 {
		p.MaxAttempts = 5
	}
	if p.InitialDelay == 0 {
		p.InitialDelay = time.Second
	}
	if p.MaxDelay == 0 {
		p.MaxDelay = time.Minute
	}
	if p.MaxAttempts < 1 || p.InitialDelay < 0 || p.MaxDelay < p.InitialDelay {
		return model.ErrInvalid
	}
	return nil
}

func retryDelay(p model.RetryPolicy, attempts int) time.Duration {
	return backoff(p.InitialDelay, p.MaxDelay, attempts)
}

func backoff(initial, limit time.Duration, attempts int) time.Duration {
	d := min(initial, limit)
	for i := 1; i < attempts; i++ {
		if d >= limit-d {
			return limit
		}
		d *= 2
	}
	return d
}

// Outbox reads both queue sizes from one snapshot.
func (a Ledger) Outbox(ctx context.Context) (model.OutboxStatus, error) {
	var out model.OutboxStatus
	err := a.Store.View(ctx, func(r store.Reader) error {
		var err error
		out.Pending, err = r.QueueSize(ctx, workEvents)
		if err != nil {
			return err
		}
		out.Dead, err = r.QueueSize(ctx, workDead)
		return err
	})
	if err != nil {
		return model.OutboxStatus{}, err
	}
	return out, nil
}

// DeadLetter returns the first quarantined event or ErrNotFound.
func (a Ledger) DeadLetter(ctx context.Context) (model.DeadLetter, error) {
	var d model.DeadLetter
	err := a.Store.View(ctx, func(r store.Reader) error {
		jobs, err := r.Jobs(ctx, store.QueueQuery{Queue: workDead, Limit: 1})
		if err != nil {
			return err
		}
		if len(jobs) == 0 {
			return model.ErrNotFound
		}
		i, err := a.decodeJob(jobs[0])
		if err != nil {
			return err
		}
		d = model.DeadLetter{Event: i.Event, Attempts: i.Attempts, FailedAt: i.FailedAt}
		return nil
	})
	if err != nil {
		return model.DeadLetter{}, err
	}
	return d, nil
}

// Requeue moves the expected dead-letter head to the live tail atomically.
// The event ID is unchanged and its retry budget starts over.
func (a Ledger) Requeue(ctx context.Context, id string) error {
	return a.removeDead(ctx, id, true)
}

// Discard permanently removes the expected dead-letter head. A successful
// commit emits outbox.discard to the store observer or the default logger.
func (a Ledger) Discard(ctx context.Context, id string) error {
	if err := a.removeDead(ctx, id, false); err != nil {
		return err
	}
	observer := LogObserver(slog.Default())
	if store, ok := a.Store.(*observedStore); ok {
		observer = store.observe
	}
	observer.Record(ctx, model.Observation{Operation: "outbox.discard", Outcome: "ok", Count: 1})
	return nil
}

func (a Ledger) removeDead(ctx context.Context, id string, requeue bool) error {
	if id == "" {
		return model.ErrInvalid
	}
	return a.Store.Update(ctx, func(t store.Tx) error {
		jobs, err := t.Claim(ctx, store.Claim{Queue: workDead, Limit: 1, Ordered: true, Now: a.now(), Lease: 30 * time.Second})
		if err != nil {
			return err
		}
		if len(jobs) == 0 {
			return model.ErrNotFound
		}
		item, err := a.decodeJob(jobs[0])
		if err != nil {
			return err
		}
		if item.Event.ID != id {
			return model.ErrConflict
		}
		if requeue {
			if err := pushWork(ctx, t, workEvents, workItem{Event: item.Event}); err != nil {
				return err
			}
		}
		return t.Ack(ctx, jobs[0], a.now())
	})
}

type batch struct {
	concurrency                       int
	tripped                           bool           // stop claiming even if a sibling subsequently succeeds
	schedule                          *queueSchedule // nil outside Worker.Run
	policy                            *model.RetryPolicy
	delivered, retried, dead, skipped int
	failures                          []error
}
