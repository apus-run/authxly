// Package rdb implements authxly.Store on top of gala/components/rdb.Provider.
//
// A single lease protects reads and writes to each Redis hash. Use an
// authoritative primary and a client supported by Gala script.NoRetry.
package rdb

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/kv"
	"github.com/apus-run/gala/components/rdb"
	"github.com/apus-run/gala/components/rdb/script"
)

const (
	defaultPrefix   = "authxly"
	defaultLockTTL  = 10 * time.Second
	defaultPollWait = 5 * time.Millisecond
)

var (
	// ErrTxClosed is returned when operating on a committed or rolled-back Tx.
	ErrTxClosed = errors.New("storage/rdb: transaction already closed")
	// ErrLockLost is returned when the lease expires before completion.
	ErrLockLost = fmt.Errorf("storage/rdb: lease lost: %w", ax.ErrConflict)
)

// commitScript atomically verifies the write lease, applies all buffered
// deletes and sets to the KV hash, and releases the lease in one Lua step.
//
// KEYS[1]: hash data key
// KEYS[2]: lease lock key
// ARGV[1]: lease token
// ARGV[2]: number of delete keys (N)
// ARGV[3..2+N]: keys to delete
// ARGV[3+N..]: alternating field, value pairs to set
var commitScript = rdb.NewScript(`
if redis.call("GET", KEYS[2]) ~= ARGV[1] then
	return 0
end
local delCount = tonumber(ARGV[2])
for i = 1, delCount do
	redis.call("HDEL", KEYS[1], ARGV[2 + i])
end
for i = 3 + delCount, #ARGV, 2 do
	redis.call("HSET", KEYS[1], ARGV[i], ARGV[i + 1])
end
redis.call("DEL", KEYS[2])
return 1
`)

var unlockScript = rdb.NewScript(`
if redis.call("GET", KEYS[1]) == ARGV[1] then
	return redis.call("DEL", KEYS[1])
end
return 0
`)

// Option configures a Store.
type Option func(*Store)

// WithPrefix sets the Redis key hash-tag prefix (defaults to "authxly").
// Both data and lock keys share the same "{prefix}" hash slot for Redis Cluster.
func WithPrefix(prefix string) Option {
	return func(s *Store) { s.prefix = prefix }
}

// WithLockTTL sets the transaction lease duration (defaults to 10s).
func WithLockTTL(ttl time.Duration) Option {
	return func(s *Store) { s.lockTTL = ttl }
}

// Store adapts a caller-owned gala/components/rdb.Provider to authxly.Store.
type Store struct {
	*kv.Store
	provider rdb.Provider
	prefix   string
	lockTTL  time.Duration
}

var _ ax.Store = (*Store)(nil)

// New creates an authxly.Store backed by a gala/components/rdb.Provider.
// The caller retains ownership of the provider lifecycle. Cluster clients
// must disable automatic redirections (MaxRedirects: -1).
func New(provider rdb.Provider, opts ...Option) *Store {
	if provider == nil {
		panic("storage/rdb: nil gala rdb provider")
	}
	s := &Store{
		provider: provider,
		prefix:   defaultPrefix,
		lockTTL:  defaultLockTTL,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	if s.prefix == "" || strings.ContainsAny(s.prefix, "{} \t\r\n") {
		panic("storage/rdb: invalid prefix")
	}
	if s.lockTTL <= 0 {
		panic("storage/rdb: lock TTL must be positive")
	}
	s.Store = kv.New(driver{s})
	return s
}

func (s *Store) dataKey() string { return "{" + s.prefix + "}:kv" }
func (s *Store) lockKey() string { return "{" + s.prefix + "}:lock" }

func (s *Store) readHash(ctx context.Context, key string) ([]byte, error) {
	b, err := s.provider.DB(ctx).HGet(ctx, s.dataKey(), key).Bytes()
	if rdb.IsNilError(err) {
		return nil, ax.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if b == nil {
		return []byte{}, nil
	}
	return bytes.Clone(b), nil
}

// View holds the same lease as writers. A lost lease invalidates the
// entire snapshot, even if the callback already read all its keys.
func (s *Store) view(ctx context.Context, fn func(kv.Reader) error) error {
	if fn == nil {
		return ax.ErrInvalid
	}
	return s.transaction(ctx, true, func(t *tx) error { return fn(&t.reader) })
}

func (s *Store) update(ctx context.Context, fn func(kv.Tx) error) error {
	if fn == nil {
		return ax.ErrInvalid
	}
	return s.transaction(ctx, false, func(t *tx) error { return fn(t) })
}

func (s *Store) transaction(ctx context.Context, readOnly bool, fn func(*tx) error) (err error) {
	if ctx == nil {
		return ax.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	token := rand.Text()
	for {
		ok, err := s.provider.DB(ctx).SetNX(ctx, s.lockKey(), token, s.lockTTL).Result()
		if err != nil {
			return err
		}
		if ok {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(defaultPollWait):
		}
	}
	t := &tx{reader: reader{store: s, ctx: ctx}}
	defer func() {
		if t.done {
			return
		}
		t.done = true
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		n, e := unlockScript.Run(cleanup, s.provider.DB(cleanup), []string{s.lockKey()}, token).Int()
		if e != nil {
			err = errors.Join(err, e)
		} else if n != 1 && !errors.Is(err, ax.ErrCommitUnknown) {
			err = errors.Join(err, ErrLockLost)
		}
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	if !readOnly {
		t.writes = make(map[string][]byte)
		t.deletes = make(map[string]struct{})
	}
	if err := fn(t); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil || readOnly || len(t.writes)+len(t.deletes) == 0 {
		return err
	}
	return t.commit(token)
}

type reader struct {
	store *Store
	ctx   context.Context
	done  bool
}

type tx struct {
	reader
	writes  map[string][]byte
	deletes map[string]struct{}
}

func (x *reader) check(ctx context.Context) error {
	if x.done {
		return ErrTxClosed
	}
	if err := x.ctx.Err(); err != nil {
		return err
	}
	if ctx != nil {
		return ctx.Err()
	}
	return nil
}

func (x *reader) Get(ctx context.Context, key string) ([]byte, error) {
	if err := x.check(ctx); err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = x.ctx
	}
	return x.store.readHash(ctx, key)
}

func (x *tx) Get(ctx context.Context, key string) ([]byte, error) {
	if err := x.check(ctx); err != nil {
		return nil, err
	}
	if _, deleted := x.deletes[key]; deleted {
		return nil, ax.ErrNotFound
	}
	if v, ok := x.writes[key]; ok {
		return bytes.Clone(v), nil
	}
	if ctx == nil {
		ctx = x.ctx
	}
	return x.store.readHash(ctx, key)
}

func (x *tx) Set(ctx context.Context, key string, value []byte) error {
	if err := x.check(ctx); err != nil {
		return err
	}
	delete(x.deletes, key)
	val := bytes.Clone(value)
	if val == nil {
		val = []byte{}
	}
	x.writes[key] = val
	return nil
}

func (x *tx) Delete(ctx context.Context, key string) error {
	if err := x.check(ctx); err != nil {
		return err
	}
	delete(x.writes, key)
	x.deletes[key] = struct{}{}
	return nil
}

func (x *tx) commit(token string) error {
	args := make([]any, 0, 2+len(x.deletes)+len(x.writes)*2)
	args = append(args, token, len(x.deletes))
	for k := range x.deletes {
		args = append(args, k)
	}
	for k, v := range x.writes {
		args = append(args, k, v)
	}

	// A second execution after a lost reply would see the released lease
	// and incorrectly report a conflict. Send the source exactly once.
	res, err := commitScript.Eval(
		x.ctx,
		script.NoRetry(x.store.provider.DB(x.ctx)),
		[]string{x.store.dataKey(), x.store.lockKey()},
		args...,
	).Int()
	if err != nil {
		return errors.Join(ax.ErrCommitUnknown, err)
	}
	x.done = true // Lua released our lease or confirmed it was already lost.
	if res != 1 {
		return ErrLockLost
	}
	return nil
}

type driver struct{ s *Store }

func (d driver) View(ctx context.Context, fn func(kv.Reader) error) error {
	return d.s.view(ctx, fn)
}
func (d driver) Update(ctx context.Context, fn func(kv.Tx) error) error {
	return d.s.update(ctx, fn)
}
