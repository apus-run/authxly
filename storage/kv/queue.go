package kv

import (
	"context"
	"crypto/rand"
	"time"

	ax "github.com/apus-run/authxly"
	port "github.com/apus-run/authxly/store"
)

func (r records) QueueSize(ctx context.Context, name string) (uint64, error) {
	if !hostQueue(name) {
		return 0, ax.ErrInvalid
	}
	return r.raw.Count(ctx, name)
}

func (r records) Jobs(ctx context.Context, q port.QueueQuery) ([]port.Job, error) {
	if !hostQueue(q.Queue) || q.Limit < 1 || q.Limit > 1000 {
		return nil, ax.ErrInvalid
	}
	jobs, err := r.raw.Select(ctx, Filter{QueueQuery: q})
	if err != nil {
		return nil, err
	}
	for i := range jobs {
		jobs[i].Lease = ""
	}
	return jobs, nil
}

func (t *mutation) Enqueue(ctx context.Context, q string, at time.Time, item []byte) error {
	if !hostQueue(q) || !at.IsZero() && !validTime(at) {
		return ax.ErrInvalid
	}
	return t.tx.Push(ctx, port.Job{Queue: q, ID: rand.Text(), Item: item, NotBefore: at})
}

func (t *mutation) Claim(ctx context.Context, c port.Claim) ([]port.Job, error) {
	if !hostQueue(c.Queue) || c.Lease <= 0 || !validTime(c.Now) || !validTime(c.Now.Add(c.Lease)) || c.Limit < 1 || c.Limit > 1000 || c.Ordered && c.Limit != 1 {
		return nil, ax.ErrInvalid
	}
	f := Filter{QueueQuery: port.QueueQuery{Queue: c.Queue, Limit: c.Limit}, Lock: true}
	if !c.Ordered {
		f.ReadyAt = c.Now
		f.SkipLocked = true
	}
	jobs, err := t.tx.Select(ctx, f)
	if err != nil {
		return nil, err
	}
	for i := range jobs {
		j := &jobs[i]
		if c.Now.Before(j.Until) || c.Now.Before(j.NotBefore) {
			return nil, nil
		}
		j.Lease = rand.Text()
		j.Until = c.Now.Add(c.Lease)
		if err := t.tx.Lease(ctx, j.Queue, j.ID, j.Lease, j.Until); err != nil {
			return nil, err
		}
	}
	return jobs, nil
}

func (t *mutation) Ack(ctx context.Context, j port.Job, at time.Time) error {
	return t.finish(ctx, j, at, true)
}

func (t *mutation) Release(ctx context.Context, j port.Job, at time.Time) error {
	return t.finish(ctx, j, at, false)
}

func (t *mutation) finish(ctx context.Context, j port.Job, at time.Time, remove bool) error {
	if j.ID == "" || !hostQueue(j.Queue) || j.Lease == "" || !validTime(at) {
		return ax.ErrInvalid
	}
	jobs, err := t.tx.Select(ctx, Filter{QueueQuery: port.QueueQuery{Queue: j.Queue, Limit: 1}, ID: j.ID, Lock: true})
	if err != nil {
		return err
	}
	if len(jobs) != 1 || jobs[0].Lease != j.Lease || !at.Before(jobs[0].Until) {
		return ax.ErrConflict
	}
	if remove {
		return t.tx.Remove(ctx, j.Queue, j.ID)
	}
	return t.tx.Lease(ctx, j.Queue, j.ID, "", time.Time{})
}
