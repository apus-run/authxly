// Package kv adapts transactional key-value backends to the domain Store.
package kv

import (
	"context"
	"strings"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/check"
	"github.com/apus-run/authxly/internal/exchangegate"
	"github.com/apus-run/authxly/model"
	port "github.com/apus-run/authxly/store"
)

// Filter is the backend's ordered queue selection. A nonempty ID means
// exact lookup. ReadyAt filters scheduled jobs and outstanding leases.
// Lock requests a claim inside Update. Only unordered claims may skip locks.
type Filter struct {
	port.QueueQuery
	ID               string
	ReadyAt          time.Time
	Lock, SkipLocked bool
}

// Reader returns detached records and ordered native queue entries.
type Reader interface {
	port.StateReader
	Select(context.Context, Filter) ([]port.Job, error)
	Count(context.Context, string) (uint64, error)
}

// Tx provides read-your-writes across records, deadlines and jobs. Set
// preserves an existing deadline, Expire replaces it, Delete clears it.
// Due returns at most limit due keys and protects them through commit.
// Push assigns the next queue position. Lease and Remove operate on a
// selection locked or validated by this same transaction.
type Tx interface {
	Reader
	Set(context.Context, string, []byte) error
	Delete(context.Context, string) error
	Expire(context.Context, string, time.Time) error
	Due(context.Context, time.Time, int) ([]string, error)
	Push(context.Context, port.Job) error
	Lease(ctx context.Context, queue, id, token string, until time.Time) error
	Remove(ctx context.Context, queue, id string) error
}

// Backend handles one isolated namespace per callback. View runs once.
// Update is serializable and may replay only proven storage rollbacks.
// Implementations must honor the same failure rules as authxly.Store.
type Backend interface {
	View(ctx context.Context, namespace string, fn func(Reader) error) error
	Update(ctx context.Context, namespace string, fn func(Tx) error) error
}

type Store struct {
	backend   Backend
	exchanges *exchangegate.Group
}

func (s *Store) exchangeGroup() *exchangegate.Group { return s.exchanges }

func groupOf(s Source) *exchangegate.Group {
	if v, ok := s.(interface{ exchangeGroup() *exchangegate.Group }); ok {
		return v.exchangeGroup()
	}
	return new(exchangegate.Group)
}

func New(b Backend) (*Store, error) {
	if check.Nil(b) {
		return nil, ax.ErrInvalid
	}
	return &Store{backend: b, exchanges: new(exchangegate.Group)}, nil
}

func (s *Store) View(ctx context.Context, fn func(ax.Reader) error) error {
	if fn == nil || ctx == nil {
		return ax.ErrInvalid
	}
	return s.backend.View(ctx, "", func(r Reader) error { return fn(records{r, namespaceOf(s.backend)}) })
}

func (s *Store) Update(ctx context.Context, fn func(ax.Tx) error) error {
	if fn == nil || ctx == nil {
		return ax.ErrInvalid
	}
	ns := namespaceOf(s.backend)
	release, err := s.exchanges.Enter(ctx, ns)
	if err != nil {
		return err
	}
	if release != nil {
		defer release()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.backend.Update(ctx, "", func(t Tx) error {
		m := &mutation{records: records{t, ns}, tx: t, ctx: ctx}
		defer func() { m.grant, m.token, m.ctx = nil, nil, nil }()
		return fn(m)
	})
}

func (s *Store) DeleteExpired(ctx context.Context, before time.Time, limit int) (int, error) {
	return sweep(ctx, s.backend, before, limit)
}

type records struct {
	raw Reader
	ns  string
}
type mutation struct {
	records
	tx  Tx
	ctx context.Context
	// Keep one owner and one credential per attempt. A retry constructs a
	// fresh mutation and a view never consults these copies.
	grant *ax.Grant
	token *model.Token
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

func (r records) State() port.StateReader { return auxiliaryReader{r.raw} }
func (t *mutation) StateTx() port.StateTx { return auxiliary{t} }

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
	return a.m.tx.Delete(c, k)
}

func (a auxiliary) Expire(c context.Context, k string, at time.Time) error {
	if reserved(k) || k == "" || !validTime(at) {
		return ax.ErrInvalid
	}
	return a.m.tx.Expire(c, k, at)
}

// Source is a KV-backed domain store. Only KV stores support these decorators.
type Source interface {
	ax.Store
	kvBackend() Backend
}

func (s *Store) kvBackend() Backend { return s.backend }
