package ledger

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/apus-run/authxly/model"
	"github.com/apus-run/authxly/store"
)

type delivery struct {
	job  store.Job
	item workItem
}

type deliverFunc func(context.Context, workItem) deliveryResult

// The initial size bounds each pass even when callbacks requeue their jobs.
// Only the owner of this queue claims, acknowledges and updates the report.
func (l Ledger) drainWork(c context.Context, prefix string, limit int, b *batch, run deliverFunc) (int, error) {
	if limit < 1 || limit > 1000 {
		return 0, model.ErrInvalid
	}
	var budget int
	if err := l.Store.View(c, func(r store.Reader) error {
		n, err := r.QueueSize(c, prefix)
		budget = int(min(n, uint64(limit)))
		return err
	}); err != nil {
		return 0, err
	}
	for budget > 0 && !b.tripped {
		if err := context.Cause(c); err != nil {
			return b.delivered, err
		}
		size := min(budget, max(1, b.concurrency))
		var group []delivery
		err := l.Store.Update(c, func(t store.Tx) error {
			group = nil
			jobs, err := t.Claim(c, store.Claim{Queue: prefix, Now: l.now(), Lease: 30 * time.Second, Limit: size, Ordered: prefix == workEvents && b.policy == nil})
			if err != nil {
				return err
			}
			if len(jobs) > size {
				return model.ErrInvalid
			}
			for _, job := range jobs {
				w, err := l.decodeJob(job)
				if err != nil {
					return err
				}
				group = append(group, delivery{job, w})
			}
			return nil
		})
		if err != nil || len(group) == 0 {
			return b.delivered, err
		}
		budget -= len(group)
		if err := l.deliverGroup(c, b, group, run); err != nil {
			return b.delivered, err
		}
	}
	return b.delivered, nil
}

func (l Ledger) invoke(c context.Context, d delivery, run deliverFunc) deliveryResult {
	if err := context.Cause(c); err != nil {
		return deliveryResult{storage: err}
	}
	// The claim may already have spent part of its lease in commit. Use
	// the ledger clock for remaining time, not the epoch of the host clock.
	timeout := min(25*time.Second, d.job.Until.Sub(l.now())-5*time.Second)
	if timeout <= 0 {
		return deliveryResult{storage: model.ErrConflict}
	}
	ctx, cancel := context.WithTimeout(c, timeout)
	defer cancel()
	if err := context.Cause(ctx); err != nil {
		return deliveryResult{storage: err}
	}
	return run(ctx, d.item)
}

func (l Ledger) deliverGroup(c context.Context, b *batch, group []delivery, run deliverFunc) error {
	if len(group) == 1 {
		return l.confirm(c, b, group[0], l.invoke(c, group[0], run))
	}
	type completion struct {
		delivery delivery
		result   deliveryResult
	}
	ctx, cancel := context.WithCancel(c)
	// Every started callback can finish reporting even if the first Ack
	// failed. Cancel before waiting, and never replay an uncertain commit.
	results := make(chan completion, len(group))
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	for _, d := range group {
		wg.Go(func() { results <- completion{d, l.invoke(ctx, d, run)} })
	}
	var failures []error
	for range group {
		done := <-results
		if len(failures) != 0 {
			// CompleteLogout may have committed independently before
			// cancellation. Preserve its reply without another Ack.
			for _, err := range []error{done.result.storage, done.result.failure} {
				if err != nil && err != context.Canceled {
					failures = append(failures, err)
				}
			}
			continue
		}
		if err := l.confirm(c, b, done.delivery, done.result); err != nil {
			cancel()
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func (l Ledger) confirm(c context.Context, b *batch, d delivery, result deliveryResult) error {
	if err := context.Cause(c); err != nil || result.storage != nil {
		return errors.Join(err, result.storage, result.failure)
	}
	// A host transaction with a lost reply is neither a confirmed skip
	// nor a known failure. Leave the original lease and retry budget intact.
	if b.policy != nil && errors.Is(result.failure, model.ErrCommitUnknown) {
		return result.failure
	}
	failure := result.failure
	skipped := d.job.Queue == workNotifications && errors.Is(failure, model.ErrNoLogoutTarget)
	if skipped {
		failure = nil
	}
	dead, err := l.ackWork(c, d.job, d.item, b.policy, failure, skipped)
	if err != nil {
		return errors.Join(failure, err)
	}
	switch {
	case skipped:
		b.skipped++
	case failure == nil:
		b.delivered++
	case b.policy == nil && d.job.Queue != workNotifications:
		return failure
	default:
		if dead {
			b.dead++
		} else {
			b.retried++
		}
		b.failures = append(b.failures, failure)
	}
	if b.schedule != nil && !b.tripped && !skipped && !result.noCallback {
		b.schedule.confirmed(failure != nil)
		b.tripped = b.schedule.probing()
	}
	return nil
}
