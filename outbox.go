package authxly

import (
	"context"
	"errors"
	"strconv"
	"time"
)

const workDead = "work/dead/"

// RetryPolicy controls failed event delivery by Worker. MaxAttempts includes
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
	d := p.InitialDelay
	for i := 1; i < attempts; i++ {
		if d >= p.MaxDelay-d {
			return p.MaxDelay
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
		if err := pushWork(ctx, t, workEvents, workItem{Event: item.Event}); err != nil {
			return err
		}
		return advance(ctx, t, workDead, h)
	})
}

func advance(ctx context.Context, t Tx, prefix string, head uint64) error {
	if err := t.Delete(ctx, prefix+strconv.FormatUint(head, 10)); err != nil {
		return err
	}
	return put(ctx, t, prefix+"head", head+1)
}

type batch struct {
	policy                   *RetryPolicy
	delivered, retried, dead int
	failures                 []error
}

func (b *batch) result(err error) (int, error) {
	return b.delivered, errors.Join(append(b.failures, err)...)
}
