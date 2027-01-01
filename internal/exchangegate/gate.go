// Package exchangegate limits speculative exchanges before a KV transaction.
// Admission never replaces read-set validation or cross-process isolation.
package exchangegate

import (
	"container/list"
	"context"
	"sync"
	"time"
)

type subjectKey struct{}

// WithSubject is a scheduling hint. The issuing transaction still authenticates
// the parent, including its subject and session, after the wait.
func WithSubject(ctx context.Context, subject string) context.Context {
	return context.WithValue(ctx, subjectKey{}, subject)
}

type key struct{ namespace, subject string }

type queue struct {
	active  int
	waiting list.List
}

// Group belongs to one KV store and is shared by its decorators.
type Group struct {
	mu     sync.Mutex
	queues map[key]*queue
}

const (
	parallel   = 1
	maxWaiting = 128
	maxWait    = time.Second
)

// Enter returns a release function only for admitted exchanges. Overflow and
// timeout fall back to the usual transaction, without issuing an extra attempt.
func (g *Group) Enter(ctx context.Context, namespace string) (func(), error) {
	subject, _ := ctx.Value(subjectKey{}).(string)
	if subject == "" {
		return nil, nil
	}
	return g.acquire(ctx, key{namespace, subject}, parallel, maxWaiting, maxWait)
}

func (g *Group) acquire(ctx context.Context, k key, limit, capacity int, wait time.Duration) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	g.mu.Lock()
	q := g.queues[k]
	if q == nil {
		if g.queues == nil {
			g.queues = make(map[key]*queue)
		}
		q = new(queue)
		g.queues[k] = q
	}
	if q.active < limit {
		q.active++
		g.mu.Unlock()
		return func() { g.release(k, q) }, nil
	}
	if q.waiting.Len() >= capacity {
		g.mu.Unlock()
		return nil, ctx.Err()
	}
	ready := make(chan struct{})
	elem := q.waiting.PushBack(ready)
	g.mu.Unlock()
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ready:
	case <-ctx.Done():
	case <-timer.C:
	}
	// A handoff may race either cancellation or the timer. The releaser
	// unlinks and closes under this same mutex, so no permit can be lost.
	g.mu.Lock()
	select {
	case <-ready:
		g.mu.Unlock()
		if err := ctx.Err(); err != nil {
			g.release(k, q)
			return nil, err
		}
		return func() { g.release(k, q) }, nil
	default:
		q.waiting.Remove(elem)
		g.mu.Unlock()
		return nil, ctx.Err()
	}
}

func (g *Group) release(k key, q *queue) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if first := q.waiting.Front(); first != nil {
		close(q.waiting.Remove(first).(chan struct{}))
		return
	}
	q.active--
	if q.active == 0 {
		delete(g.queues, k)
	}
}
