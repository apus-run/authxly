// Package memory provides a process-local transactional store for tests and examples.
package memory

import (
	"bytes"
	"context"
	"maps"
	"sync"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/kv"
)

// Writers clone the last immutable snapshot. Readers only hold the mutex
// long enough to take a reference to it.
type Store struct {
	*kv.Store
	gate chan struct{}
	mu   sync.Mutex
	data map[string][]byte
}

func New() *Store {
	s := &Store{gate: make(chan struct{}, 1), data: make(map[string][]byte)}
	s.Store = kv.New(driver{s})
	return s
}

func (s *Store) snapshot(ctx context.Context) reader {
	s.mu.Lock()
	defer s.mu.Unlock()
	return reader{ctx, s.data}
}

func (s *Store) view(ctx context.Context, fn func(kv.Reader) error) error {
	if ctx == nil || fn == nil {
		return ax.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	r := s.snapshot(ctx)
	defer func() { r.data = nil }()
	if err := fn(&r); err != nil {
		return err
	}
	return ctx.Err()
}

func (s *Store) update(ctx context.Context, fn func(kv.Tx) error) error {
	if ctx == nil || fn == nil {
		return ax.ErrInvalid
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case s.gate <- struct{}{}:
	}
	defer func() { <-s.gate }()
	if err := ctx.Err(); err != nil {
		return err
	}
	t := tx{s.snapshot(ctx)}
	t.data = maps.Clone(t.data)
	defer func() { t.data = nil }()
	if err := fn(&t); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	s.data = t.data
	s.mu.Unlock()
	return nil
}

type reader struct {
	ctx  context.Context
	data map[string][]byte
}

func (r *reader) check(ctx context.Context) error {
	if ctx == nil || r.data == nil {
		return ax.ErrInvalid
	}
	if err := r.ctx.Err(); err != nil {
		return err
	}
	return ctx.Err()
}

func (r *reader) Get(ctx context.Context, k string) ([]byte, error) {
	if err := r.check(ctx); err != nil {
		return nil, err
	}
	v, ok := r.data[k]
	if !ok {
		return nil, ax.ErrNotFound
	}
	return bytes.Clone(v), nil
}

type tx struct{ reader }

func (t *tx) Set(ctx context.Context, k string, v []byte) error {
	if err := t.check(ctx); err != nil {
		return err
	}
	t.data[k] = bytes.Clone(v)
	return nil
}

func (t *tx) Delete(ctx context.Context, k string) error {
	if err := t.check(ctx); err != nil {
		return err
	}
	delete(t.data, k)
	return nil
}

type driver struct{ s *Store }

func (d driver) View(ctx context.Context, fn func(kv.Reader) error) error {
	return d.s.view(ctx, fn)
}

func (d driver) Update(ctx context.Context, fn func(kv.Tx) error) error {
	return d.s.update(ctx, fn)
}
