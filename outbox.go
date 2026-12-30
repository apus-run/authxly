package authxly

import (
	"context"
	"log/slog"
	"strconv"
	"time"
)

const workDead = "work/dead/"
const recordingKey = "settings/event-recording"

// SetEventRecording controls new outbox entries for this entire store
// partition. Existing events and required logout work are unaffected.
func (a *Admin) SetEventRecording(ctx context.Context, enabled bool) error {
	return a.ledger.Store.Update(ctx, func(tx Tx) error {
		if enabled {
			return tx.StateTx().Delete(ctx, recordingKey)
		}
		return put(ctx, tx, recordingKey, false)
	})
}

// RetryPolicy controls per-item delays for events and logout work.
// Only events are moved to dead letters. MaxAttempts includes
// the first attempt. Zero values select 5 attempts, 1 second and 1 minute.
type RetryPolicy struct {
	MaxAttempts            int
	InitialDelay, MaxDelay time.Duration
}

func (p *RetryPolicy) defaults() error {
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
		return ErrInvalid
	}
	return nil
}

func (p RetryPolicy) delay(attempts int) time.Duration {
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

// OutboxStatus counts queued events, including leased or deferred ones.
type OutboxStatus struct{ Pending, Dead uint64 }

// DeadLetter omits the consumer's error, which may contain sensitive data.
type DeadLetter struct {
	Event    Event
	Attempts int
	FailedAt time.Time
}

func bounds(ctx context.Context, r Reader, prefix string) (head, tail uint64, err error) {
	if _, err = load(ctx, r, prefix+"head", &head); err != nil {
		return
	}
	if _, err = load(ctx, r, prefix+"tail", &tail); err == nil && tail < head {
		err = ErrInvalid
	}
	return
}

// Outbox reads both queue sizes from one snapshot.
func (a *Admin) Outbox(ctx context.Context) (OutboxStatus, error) {
	var out OutboxStatus
	err := a.ledger.Store.View(ctx, func(r Reader) error {
		h, t, err := bounds(ctx, r, workEvents)
		if err != nil {
			return err
		}
		dh, dt, err := bounds(ctx, r, workDead)
		if err != nil {
			return err
		}
		out = OutboxStatus{Pending: t - h, Dead: dt - dh}
		return nil
	})
	if err != nil {
		return OutboxStatus{}, err
	}
	return out, nil
}

func (l Ledger) dead(ctx context.Context, r Reader) (workItem, uint64, error) {
	h, t, err := bounds(ctx, r, workDead)
	if err != nil {
		return workItem{}, 0, err
	}
	if h == t {
		return workItem{}, 0, ErrNotFound
	}
	var item workItem
	ok, err := load(ctx, r, workDead+strconv.FormatUint(h, 10), &item)
	if err != nil {
		return workItem{}, 0, err
	}
	if !ok || item.Event.ID == "" || item.Event.Kind == "" {
		return workItem{}, 0, ErrInvalid
	}
	if item.Event.Issuer != l.Issuer {
		return workItem{}, 0, ErrConflict
	}
	return item, h, nil
}

// DeadLetter returns the first quarantined event or ErrNotFound.
func (a *Admin) DeadLetter(ctx context.Context) (DeadLetter, error) {
	var d DeadLetter
	err := a.ledger.Store.View(ctx, func(r Reader) error {
		i, _, err := a.ledger.dead(ctx, r)
		if err != nil {
			return err
		}
		d = DeadLetter{Event: i.Event, Attempts: i.Attempts, FailedAt: i.FailedAt}
		return nil
	})
	if err != nil {
		return DeadLetter{}, err
	}
	return d, nil
}

// Requeue moves the expected dead-letter head to the live tail atomically.
// The event ID is unchanged and its retry budget starts over.
func (a *Admin) Requeue(ctx context.Context, id string) error {
	return a.removeDead(ctx, id, true)
}

// Discard permanently removes the expected dead-letter head. A successful
// commit emits outbox.discard to the store observer or the default logger.
func (a *Admin) Discard(ctx context.Context, id string) error {
	if err := a.removeDead(ctx, id, false); err != nil {
		return err
	}
	observer := LogObserver(slog.Default())
	if store, ok := a.ledger.Store.(*observedStore); ok {
		observer = store.observe
	}
	observer.record(ctx, Observation{Operation: "outbox.discard", Outcome: "ok", Count: 1})
	return nil
}

func (a *Admin) removeDead(ctx context.Context, id string, requeue bool) error {
	if id == "" {
		return ErrInvalid
	}
	return a.ledger.Store.Update(ctx, func(t Tx) error {
		item, h, err := a.ledger.dead(ctx, t)
		if err != nil {
			return err
		}
		if item.Event.ID != id {
			return ErrConflict
		}
		if requeue {
			if err := pushWork(ctx, t, workEvents, workItem{Event: item.Event}); err != nil {
				return err
			}
		}
		return advance(ctx, t, workDead, h)
	})
}

func advance(ctx context.Context, t Tx, prefix string, head uint64) error {
	if err := t.StateTx().Delete(ctx, prefix+strconv.FormatUint(head, 10)); err != nil {
		return err
	}
	return put(ctx, t, prefix+"head", head+1)
}

type batch struct {
	policy                            *RetryPolicy
	delivered, retried, dead, skipped int
	failures                          []error
}
