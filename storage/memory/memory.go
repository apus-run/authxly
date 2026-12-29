// Package memory provides a process-local transactional store for tests and examples.
package memory

import (
	"bytes"
	"context"
	"errors"
	ax "github.com/apus-run/authxly"
	"maps"
	"sync"
)

type Store struct {
	gate chan struct{}
	mu   sync.RWMutex
	data map[string][]byte
}

func New() *Store { return &Store{gate: make(chan struct{}, 1), data: make(map[string][]byte)} }
func (s *Store) lock(c context.Context) error {
	select {
	case <-c.Done():
		return c.Err()
	case s.gate <- struct{}{}:
	}
	if e := c.Err(); e != nil {
		s.unlock()
		return e
	}
	return nil
}
func (s *Store) unlock() { <-s.gate }
func get(m map[string][]byte, k string) ([]byte, error) {
	v, ok := m[k]
	if !ok {
		return nil, ax.ErrNotFound
	}
	return bytes.Clone(v), nil
}
func (s *Store) Get(c context.Context, k string) ([]byte, error) {
	if e := c.Err(); e != nil {
		return nil, e
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return get(s.data, k)
}
func (s *Store) View(c context.Context, fn func(func(context.Context, string) ([]byte, error)) error) error {
	if e := c.Err(); e != nil {
		return e
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return fn(func(ctx context.Context, k string) ([]byte, error) {
		if e := c.Err(); e != nil {
			return nil, e
		}
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		return get(s.data, k)
	})
}
func (s *Store) Set(c context.Context, k string, v []byte) error {
	if e := s.lock(c); e != nil {
		return e
	}
	defer s.unlock()
	s.mu.Lock()
	s.data[k] = bytes.Clone(v)
	s.mu.Unlock()
	return nil
}
func (s *Store) Delete(c context.Context, k string) error {
	if e := s.lock(c); e != nil {
		return e
	}
	defer s.unlock()
	s.mu.Lock()
	delete(s.data, k)
	s.mu.Unlock()
	return nil
}

type tx struct {
	s *Store
	c context.Context
	m map[string][]byte
}

func (s *Store) BeginTx(c context.Context) (ax.Tx, error) {
	if e := s.lock(c); e != nil {
		return nil, e
	}
	s.mu.RLock()
	clone := maps.Clone(s.data)
	s.mu.RUnlock()
	return &tx{s, c, clone}, nil
}
func (t *tx) check(c context.Context) error {
	if t.s == nil {
		return errors.New("transaction closed")
	}
	if e := t.c.Err(); e != nil {
		return e
	}
	return c.Err()
}
func (t *tx) Get(c context.Context, k string) ([]byte, error) {
	if e := t.check(c); e != nil {
		return nil, e
	}
	return get(t.m, k)
}
func (t *tx) Set(c context.Context, k string, v []byte) error {
	if e := t.check(c); e != nil {
		return e
	}
	t.m[k] = bytes.Clone(v)
	return nil
}
func (t *tx) Delete(c context.Context, k string) error {
	if e := t.check(c); e != nil {
		return e
	}
	delete(t.m, k)
	return nil
}
func (t *tx) Commit() error {
	if e := t.check(t.c); e != nil {
		_ = t.Rollback()
		return e
	}
	t.s.mu.Lock()
	t.s.data = t.m
	t.s.mu.Unlock()
	return t.Rollback()
}
func (t *tx) Rollback() error {
	if t.s == nil {
		return errors.New("transaction closed")
	}
	t.s.unlock()
	t.s = nil
	t.m = nil
	return nil
}
