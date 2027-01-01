// Package memory provides a process-local optimistic store for tests and examples.
package memory

import (
	"bytes"
	"cmp"
	"context"
	"hash/maphash"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/kv"
	port "github.com/apus-run/authxly/store"
)

// Each partition publishes immutable snapshots. No lock spans a callback.
// Record pointers double as versions, including nil for absent keys.
type Store struct {
	*kv.Store
	partitions sync.Map
}

type row struct {
	data     []byte
	deadline time.Time
}

type queue struct {
	next uint64
	jobs []*port.Job
}

type snapshot struct {
	data   [64]map[string]*row
	queues map[string]*queue
}

var seed = maphash.MakeSeed()

func shard(k string) uint64           { return maphash.String(seed, k) % 64 }
func (s *snapshot) get(k string) *row { return s.data[shard(k)][k] }

// Copy only shards touched by this transaction. Published rows stay immutable.
func (s *snapshot) apply(writes map[string]*row) {
	var copied [64]bool
	for k, v := range writes {
		i := shard(k)
		if !copied[i] {
			if s.data[i] == nil {
				s.data[i] = make(map[string]*row)
			} else {
				s.data[i] = maps.Clone(s.data[i])
			}
			copied[i] = true
		}
		if v == nil {
			delete(s.data[i], k)
		} else {
			s.data[i][k] = v
		}
	}
}

func New() *Store {
	s := new(Store)
	s.Store, _ = kv.New(driver{s}) // A concrete driver cannot be nil.
	return s
}

type partition struct {
	atomic.Pointer[snapshot]
	publish chan struct{}
}

func (s *Store) partition(ns string) *partition {
	if p, ok := s.partitions.Load(ns); ok {
		return p.(*partition)
	}
	p := &partition{publish: make(chan struct{}, 1)}
	p.Store(&snapshot{queues: map[string]*queue{}})
	actual, _ := s.partitions.LoadOrStore(ns, p)
	return actual.(*partition)
}

type driver struct{ s *Store }

// Avoid repeating a full snapshot scan for each small cleanup batch.
func (driver) SingleExpiryBatch() bool { return true }

type reader struct {
	ctx  context.Context
	base *snapshot
}

func (r *reader) check(ctx context.Context) error {
	if r.base == nil || ctx == nil {
		return ax.ErrInvalid
	}
	if err := r.ctx.Err(); err != nil {
		return err
	}
	return ctx.Err()
}

func (d driver) View(ctx context.Context, ns string, fn func(kv.Reader) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r := reader{ctx, d.s.partition(ns).Load()}
	defer func() { r.base = nil }()
	if err := fn(&r); err != nil {
		return err
	}
	return ctx.Err()
}

func (r *reader) Get(c context.Context, k string) ([]byte, error) {
	if err := r.check(c); err != nil {
		return nil, err
	}
	v := r.base.get(k)
	if v == nil {
		return nil, ax.ErrNotFound
	}
	return bytes.Clone(v.data), nil
}

func (r *reader) Count(c context.Context, q string) (uint64, error) {
	if err := r.check(c); err != nil {
		return 0, err
	}
	return size(r.base.queues[q]), nil
}

func size(q *queue) uint64 {
	if q == nil {
		return 0
	}
	return uint64(len(q.jobs))
}

func (r *reader) Select(c context.Context, f kv.Filter) ([]port.Job, error) {
	if err := r.check(c); err != nil {
		return nil, err
	}
	return selectJobs(r.base.queues[f.Queue], f), nil
}

func selectJobs(q *queue, f kv.Filter) []port.Job {
	if q == nil {
		return nil
	}
	var out []port.Job
	for _, ptr := range q.jobs {
		j := *ptr
		if j.Position <= f.After || f.ID != "" && f.ID != j.ID {
			continue
		}
		if !f.ReadyAt.IsZero() && (f.ReadyAt.Before(j.NotBefore) || f.ReadyAt.Before(j.Until)) {
			continue
		}
		j.Item = bytes.Clone(j.Item)
		out = append(out, j)
		if len(out) == f.Limit {
			break
		}
	}
	return out
}

type tx struct {
	reader
	reads   map[string]bool
	writes  map[string]*row
	queues  map[string]*queue
	scanned bool
	pending map[string][]port.Job
}

func (d driver) Update(ctx context.Context, ns string, fn func(kv.Tx) error) error {
	p := d.s.partition(ns)
	return kv.Retry(ctx, func() (bool, error) {
		t := &tx{reader: reader{ctx, p.Load()}, reads: make(map[string]bool), writes: make(map[string]*row), queues: make(map[string]*queue)}
		defer func() { t.base = nil }()
		if err := fn(t); err != nil {
			return false, err
		}
		// Only publication is serialized. A slow/reentrant callback holds
		// no lock and readers retain their original immutable snapshot.
		select {
		case p.publish <- struct{}{}:
			defer func() { <-p.publish }()
		case <-ctx.Done():
			return false, ctx.Err()
		}
		if err := ctx.Err(); err != nil {
			return false, err
		}
		prev := p.Load()
		if prev != t.base && !t.valid(prev) {
			return true, nil
		}
		if len(t.writes)+len(t.queues)+len(t.pending) == 0 {
			return false, nil
		}
		next := *prev
		next.apply(t.writes)
		if len(t.queues)+len(t.pending) > 0 {
			next.queues = maps.Clone(prev.queues)
			maps.Copy(next.queues, t.queues)
			for name, adds := range t.pending {
				next.queues[name] = appendJobs(prev.queues[name], adds)
			}
		}
		if err := ctx.Err(); err != nil {
			return false, err
		}
		p.Store(&next)
		return false, nil
	})
}

func (t *tx) valid(now *snapshot) bool {
	if t.scanned {
		return false
	}
	for k := range t.reads {
		if now.get(k) != t.base.get(k) {
			return false
		}
	}
	for q := range t.queues {
		if now.queues[q] != t.base.queues[q] {
			return false
		}
	}
	return true
}

func (t *tx) read(k string) *row {
	t.reads[k] = true
	if v, ok := t.writes[k]; ok {
		return v
	}
	return t.base.get(k)
}

func (t *tx) Get(c context.Context, k string) ([]byte, error) {
	if err := t.check(c); err != nil {
		return nil, err
	}
	v := t.read(k)
	if v == nil {
		return nil, ax.ErrNotFound
	}
	return bytes.Clone(v.data), nil
}

func (t *tx) Set(c context.Context, k string, v []byte) error {
	if err := t.check(c); err != nil {
		return err
	}
	r := &row{data: bytes.Clone(v)}
	if old := t.read(k); old != nil {
		r.deadline = old.deadline
	}
	t.writes[k] = r
	return nil
}

func (t *tx) Delete(c context.Context, k string) error {
	if err := t.check(c); err != nil {
		return err
	}
	t.read(k)
	t.writes[k] = nil
	return nil
}

func (t *tx) Expire(c context.Context, k string, at time.Time) error {
	if err := t.check(c); err != nil {
		return err
	}
	if old := t.read(k); old != nil {
		t.writes[k] = &row{data: old.data, deadline: at}
	}
	return nil
}

func (t *tx) Due(c context.Context, before time.Time, n int) ([]string, error) {
	if err := t.check(c); err != nil {
		return nil, err
	}
	t.scanned = true
	var keys []string
	for _, part := range t.base.data {
		for k, v := range part {
			if !v.deadline.IsZero() && !v.deadline.After(before) {
				keys = append(keys, k)
			}
		}
	}
	slices.SortFunc(keys, func(a, b string) int {
		if order := t.base.get(a).deadline.Compare(t.base.get(b).deadline); order != 0 {
			return order
		}
		return cmp.Compare(a, b)
	})
	return keys[:min(len(keys), n)], nil
}

func appendJobs(old *queue, adds []port.Job) *queue {
	q := new(queue)
	if old != nil {
		q.next = old.next
		q.jobs = make([]*port.Job, len(old.jobs), len(old.jobs)+len(adds))
		copy(q.jobs, old.jobs)
	}
	for _, j := range adds {
		q.push(j)
	}
	return q
}

func (q *queue) push(j port.Job) { q.next++; j.Position = q.next; q.jobs = append(q.jobs, &j) }
func (t *tx) queue(name string) *queue {
	if q, ok := t.queues[name]; ok {
		return q
	}
	q := appendJobs(t.base.queues[name], t.pending[name])
	delete(t.pending, name)
	t.queues[name] = q
	return q
}

func (t *tx) Count(c context.Context, q string) (uint64, error) {
	if err := t.check(c); err != nil {
		return 0, err
	}
	return size(t.queue(q)), nil
}

func (t *tx) Select(c context.Context, f kv.Filter) ([]port.Job, error) {
	if err := t.check(c); err != nil {
		return nil, err
	}
	return selectJobs(t.queue(f.Queue), f), nil
}

func (t *tx) Push(c context.Context, j port.Job) error {
	if err := t.check(c); err != nil {
		return err
	}
	// Producers that never inspect a queue can append at publication
	// without re-running unrelated business logic after another producer.
	j.Item = bytes.Clone(j.Item)
	if q := t.queues[j.Queue]; q != nil {
		q.push(j)
	} else {
		if t.pending == nil {
			t.pending = make(map[string][]port.Job)
		}
		t.pending[j.Queue] = append(t.pending[j.Queue], j)
	}
	return nil
}

func (t *tx) Lease(c context.Context, q, id, token string, until time.Time) error {
	if err := t.check(c); err != nil {
		return err
	}
	for i := range t.queue(q).jobs {
		j := *t.queues[q].jobs[i]
		if j.ID == id {
			j.Lease, j.Until = token, until
			t.queues[q].jobs[i] = &j
			return nil
		}
	}
	return ax.ErrConflict
}

func (t *tx) Remove(c context.Context, name, id string) error {
	if err := t.check(c); err != nil {
		return err
	}
	q := t.queue(name)
	for i, j := range q.jobs {
		if j.ID == id {
			q.jobs = slices.Delete(q.jobs, i, i+1)
			return nil
		}
	}
	return ax.ErrConflict
}
