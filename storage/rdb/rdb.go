// Package rdb implements authxly.Store on top of gala/components/rdb.Provider.
//
// It stores KV records in a single Redis hash and serializes write transactions
// with a lease-guarded Lua commit script so read-your-writes, absent-key
// concurrency, atomic multi-key commits, and rollbacks satisfy authxly's
// transactional contract across standalone, sentinel, and cluster deployments.
package rdb

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"time"

	"github.com/apus-run/gala/components/rdb"

	ax "github.com/apus-run/authxly"
)

const (
	defaultPrefix   = "authxly"
	defaultLockTTL  = 10 * time.Second
	defaultPollWait = 5 * time.Millisecond
)

var (
	// ErrTxClosed is returned when operating on a committed or rolled-back Tx.
	ErrTxClosed = errors.New("storage/rdb: transaction already closed")
	// ErrLockLost is returned when the write lease expired before Commit.
	ErrLockLost = errors.New("storage/rdb: write lease lost before commit")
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

// WithLockTTL sets the write transaction lease duration (defaults to 10s).
func WithLockTTL(ttl time.Duration) Option {
	return func(s *Store) { s.lockTTL = ttl }
}

// Store adapts a caller-owned gala/components/rdb.Provider to authxly.Store.
type Store struct {
	provider rdb.Provider
	prefix   string
	lockTTL  time.Duration
}

var _ ax.Store = (*Store)(nil)

// New creates an authxly.Store backed by a gala/components/rdb.Provider.
// The caller retains ownership of the provider lifecycle.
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
	return s
}

func (s *Store) dataKey() string { return "{" + s.prefix + "}:kv" }
func (s *Store) lockKey() string { return "{" + s.prefix + "}:lock" }

// Get reads a single key directly from Redis.
func (s *Store) Get(ctx context.Context, key string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.readHash(ctx, key)
}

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

// Set writes a key inside a serialized write transaction.
func (s *Store) Set(ctx context.Context, key string, value []byte) error {
	return ax.Update(ctx, s, func(t ax.Tx) error { return t.Set(ctx, key, value) })
}

// Delete removes a key inside a serialized write transaction.
func (s *Store) Delete(ctx context.Context, key string) error {
	return ax.Update(ctx, s, func(t ax.Tx) error { return t.Delete(ctx, key) })
}

// View runs a lock-free read callback. Each individual read sees a committed
// value because Commit applies all writes in a single atomic Lua script, but
// multiple reads within the callback do not form a multi-key MVCC snapshot.
func (s *Store) View(ctx context.Context, fn func(func(context.Context, string) ([]byte, error)) error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn(func(rctx context.Context, k string) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if rctx == nil {
			rctx = ctx
		}
		if err := rctx.Err(); err != nil {
			return nil, err
		}
		return s.readHash(rctx, k)
	})
}

// BeginTx acquires the write lease and starts a buffered transaction.
func (s *Store) BeginTx(ctx context.Context) (ax.Tx, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	token := rand.Text()
	for {
		ok, err := s.provider.DB(ctx).SetNX(ctx, s.lockKey(), token, s.lockTTL).Result()
		if err != nil {
			return nil, err
		}
		if ok {
			return &tx{
				store:   s,
				ctx:     ctx,
				token:   token,
				writes:  make(map[string][]byte),
				deletes: make(map[string]struct{}),
			}, nil
		}
		timer := time.NewTimer(defaultPollWait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

type tx struct {
	store   *Store
	ctx     context.Context
	token   string
	writes  map[string][]byte
	deletes map[string]struct{}
	done    bool
}

func (x *tx) check(ctx context.Context) error {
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

func (x *tx) Commit() error {
	if x.done {
		return ErrTxClosed
	}
	if err := x.ctx.Err(); err != nil {
		_ = x.Rollback()
		return err
	}
	x.done = true

	args := make([]any, 0, 2+len(x.deletes)+len(x.writes)*2)
	args = append(args, x.token, len(x.deletes))
	for k := range x.deletes {
		args = append(args, k)
	}
	for k, v := range x.writes {
		args = append(args, k, v)
	}

	res, err := commitScript.Run(
		x.ctx,
		x.store.provider.DB(x.ctx),
		[]string{x.store.dataKey(), x.store.lockKey()},
		args...,
	).Int()
	if err != nil {
		return err
	}
	if res != 1 {
		return ErrLockLost
	}
	return nil
}

func (x *tx) Rollback() error {
	if x.done {
		return ErrTxClosed
	}
	x.done = true
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(x.ctx), 2*time.Second)
	defer cancel()
	_, err := unlockScript.Run(
		cleanupCtx,
		x.store.provider.DB(cleanupCtx),
		[]string{x.store.lockKey()},
		x.token,
	).Int()
	return err
}
