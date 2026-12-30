// Package kv adapts transactional key-value backends to the domain Store.
package kv

import (
	"context"
	"strings"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/check"
)

type Reader = ax.StateReader
type Tx interface {
	Reader
	Set(context.Context, string, []byte) error
	Delete(context.Context, string) error
}

// Backend is the small persistence port for implementing an authxly.Store over atomic KV.
type Backend interface {
	View(context.Context, func(Reader) error) error
	Update(context.Context, func(Tx) error) error
}

type Store struct{ backend Backend }

func New(b Backend) *Store {
	if check.Nil(b) {
		panic("authxly: missing backend")
	}
	return &Store{b}
}

func (s *Store) View(ctx context.Context, fn func(ax.Reader) error) error {
	if fn == nil || ctx == nil {
		return ax.ErrInvalid
	}
	return s.backend.View(ctx, func(r Reader) error { return fn(records{r}) })
}

func (s *Store) Update(ctx context.Context, fn func(ax.Tx) error) error {
	if fn == nil || ctx == nil {
		return ax.ErrInvalid
	}
	return s.backend.Update(ctx, func(t Tx) error {
		m := &mutation{records: records{t}, tx: t, ctx: ctx}
		defer func() { m.grant, m.token, m.ctx = nil, nil, nil }()
		return fn(m)
	})
}

func (s *Store) DeleteExpired(ctx context.Context, before time.Time, limit int) (int, error) {
	return sweep(ctx, s.backend, before, limit)
}

type records struct{ raw Reader }
type mutation struct {
	records
	tx  Tx
	ctx context.Context
	// Keep one owner and one credential per attempt. A retry constructs a
	// fresh mutation and a view never consults these copies.
	grant *ax.Grant
	token *ax.Token
}

func (t *mutation) check(ctx context.Context) error {
	if ctx == nil || t.ctx == nil {
		return ax.ErrInvalid
	}
	if err := t.ctx.Err(); err != nil {
		return err
	}
	return ctx.Err()
}

func (r records) State() ax.StateReader { return auxiliaryReader{r.raw} }
func (t *mutation) StateTx() ax.StateTx { return auxiliary{t} }

// Only the adapter can modify domain records and their secondary indexes.
// The state port remains available for independent application receipts.
func reserved(key string) bool {
	space, _, _ := strings.Cut(key, "/")
	switch space {
	case "grant", "token", "interaction", "family", "owner", "current", "expiry":
		return true
	}
	return false
}

type auxiliaryReader struct{ raw Reader }

func (r auxiliaryReader) Get(ctx context.Context, key string) ([]byte, error) {
	if reserved(key) {
		return nil, ax.ErrInvalid
	}
	return r.raw.Get(ctx, key)
}

type auxiliary struct{ m *mutation }

func (a auxiliary) Get(c context.Context, k string) ([]byte, error) { return a.m.State().Get(c, k) }
func (a auxiliary) Set(c context.Context, k string, v []byte) error {
	if reserved(k) {
		return ax.ErrInvalid
	}
	return a.m.tx.Set(c, k, v)
}

func (a auxiliary) Delete(c context.Context, k string) error {
	if reserved(k) {
		return ax.ErrInvalid
	}
	if err := a.m.tx.Delete(c, deadlineKey(k)); err != nil {
		return err
	}
	return a.m.tx.Delete(c, k)
}

func (a auxiliary) Expire(c context.Context, k string, at time.Time) error {
	if reserved(k) || k == "" || at.IsZero() {
		return ax.ErrInvalid
	}
	if err := put(c, a.m.tx, deadlineKey(k), at); err != nil {
		return err
	}
	return schedule(c, a.m.tx, k, at)
}

// Source is a KV-backed domain store. Only KV stores support these decorators.
type Source interface {
	ax.Store
	kvBackend() Backend
}

func (s *Store) kvBackend() Backend { return s.backend }
