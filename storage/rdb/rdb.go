// Package rdb implements optimistic transactions on an authoritative Redis
// primary. Each partition uses one cluster slot and requires no eviction.
package rdb

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/apus-run/gala/components/rdb"
	"github.com/apus-run/gala/components/rdb/script"
	"github.com/redis/go-redis/v9"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/check"
	"github.com/apus-run/authxly/storage/kv"
)

var ErrTxClosed = errors.New("storage/rdb: transaction already closed")
var changed = fmt.Errorf("storage/rdb: observed version changed: %w", ax.ErrConflict)

type Option func(*Store)

func WithPrefix(prefix string) Option { return func(s *Store) { s.prefix = prefix } }

type Store struct {
	*kv.Store
	provider rdb.Provider
	prefix   string
}

func New(provider rdb.Provider, opts ...Option) (*Store, error) {
	if check.Nil(provider) {
		return nil, fmt.Errorf("storage/rdb: nil provider: %w", ax.ErrInvalid)
	}
	s := &Store{provider: provider, prefix: "authxly"}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	if s.prefix == "" || strings.ContainsAny(s.prefix, "{} \t\r\n") {
		return nil, fmt.Errorf("storage/rdb: invalid prefix: %w", ax.ErrInvalid)
	}
	var err error
	s.Store, err = kv.New(driver{s})
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) space(ns string) string {
	return "{" + s.prefix + ":" + fmt.Sprintf("%x", []byte(ns)) + "}:"
}

type driver struct{ s *Store }

// Queue and expiration scans observe a version without reading the value.
// A loaded value may be empty. A missing record has an empty version.
type observation struct {
	claimOnly bool
	version   string
	value     string
	loaded    bool
}

type reader struct {
	ctx      context.Context
	store    *Store
	base     string
	versions map[string]observation
	invalid  bool
}

type change struct {
	value        []byte
	set, deleted bool
	expiry       string
}

type tx struct {
	reader
	changes map[string]*change
	queues  map[string]*delta
}

func (d driver) begin(ctx context.Context, ns string) *tx {
	return &tx{reader: reader{ctx: ctx, store: d.s, base: d.s.space(ns), versions: make(map[string]observation)}, changes: make(map[string]*change), queues: make(map[string]*delta)}
}

func (d driver) View(ctx context.Context, ns string, fn func(kv.Reader) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	t := d.begin(ctx, ns)
	defer func() { t.ctx = nil }()
	if err := fn(&t.reader); err != nil {
		return err
	}
	if t.invalid {
		return changed
	}
	return ctx.Err()
}

func (d driver) Update(ctx context.Context, ns string, fn func(kv.Tx) error) error {
	return kv.Retry(ctx, func() (bool, error) {
		t := d.begin(ctx, ns)
		defer func() { t.ctx = nil }()
		if err := fn(t); err != nil {
			if err == changed && t.invalid {
				return true, nil
			}
			return false, err
		}
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if t.invalid {
			return true, nil
		}
		return t.commit()
	})
}

func (r *reader) check(ctx context.Context) error {
	if r.ctx == nil {
		return ErrTxClosed
	}
	if ctx == nil {
		return ax.ErrInvalid
	}
	if r.invalid {
		return changed
	}
	if err := r.ctx.Err(); err != nil {
		return err
	}
	return ctx.Err()
}

// Every additional read validates the preceding observations in the same
// script, so callbacks cannot consume values from a fractured snapshot.
const guard = `
local n = tonumber(ARGV[1])
for i=1,n do
 if (redis.call('HGET',KEYS[i],ARGV[i*2]) or '') ~= ARGV[i*2+1] then return {0} end
end
local pos=n*2+2
local k=KEYS[n+1]
`

var readRecord = rdb.NewScript(guard + `
return {1,redis.call('HGET',k,'rev') or '',redis.call('HGET',k,'value') or '',redis.call('HGET',k,'expiry') or ''}
`)

func (r *reader) guard() ([]string, []any) {
	keys := make([]string, 0, len(r.versions)+2)
	args := make([]any, 1, 2*len(r.versions)+8)
	args[0] = len(r.versions)
	for key, v := range r.versions {
		keys = append(keys, key)
		field := "rev"
		if v.claimOnly {
			field = "claimRev"
		}
		args = append(args, field, v.version)
	}
	return keys, args
}

func (r *reader) read(c context.Context, op *rdb.Script, key string, extra []string, params ...any) ([]any, error) {
	if err := r.check(c); err != nil {
		return nil, err
	}
	keys, args := r.guard()
	keys = append(keys, key)
	keys = append(keys, extra...)
	raw, err := op.Run(c, r.store.provider.DB(c), keys, append(args, params...)...).Slice()
	if err != nil {
		return nil, err
	}
	if len(raw) < 2 {
		r.invalid = true
		return nil, changed
	}
	r.versions[key] = observation{version: raw[1].(string)}
	return raw[2:], nil
}

func (r *reader) Get(c context.Context, k string) ([]byte, error) {
	key := r.base + "v:" + k
	row := r.versions[key]
	if row.loaded {
		if err := r.check(c); err != nil {
			return nil, err
		}
	} else {
		data, err := r.read(c, readRecord, key, nil)
		if err != nil {
			return nil, err
		}
		row = r.versions[key]
		row.value, row.loaded = data[0].(string), true
		r.versions[key] = row
	}
	if row.version == "" {
		return nil, ax.ErrNotFound
	}
	return []byte(row.value), nil
}

func (t *tx) Get(c context.Context, k string) ([]byte, error) {
	if err := t.check(c); err != nil {
		return nil, err
	}
	if v := t.changes[k]; v != nil {
		if v.set {
			return bytes.Clone(v.value), nil
		}
		if v.deleted {
			return nil, ax.ErrNotFound
		}
	}
	return t.reader.Get(c, k)
}

func (t *tx) change(k string) *change {
	v := t.changes[k]
	if v == nil {
		v = new(change)
		t.changes[k] = v
	}
	return v
}

func (t *tx) Set(c context.Context, k string, b []byte) error {
	if err := t.check(c); err != nil {
		return err
	}
	v := t.change(k)
	v.value = bytes.Clone(b)
	v.set = true
	return nil
}

func (t *tx) Delete(c context.Context, k string) error {
	if err := t.check(c); err != nil {
		return err
	}
	t.changes[k] = &change{deleted: true}
	return nil
}

// A fixed-width prefix orders signed nanoseconds without a lossy Lua float.
func stamp(at time.Time) string {
	if at.IsZero() {
		return ""
	}
	return fmt.Sprintf("%016x", uint64(at.UnixNano())^(1<<63))
}

func (t *tx) Expire(c context.Context, k string, at time.Time) error {
	if err := t.check(c); err != nil {
		return err
	}
	if v := t.changes[k]; v == nil || !v.set {
		if _, err := t.Get(c, k); errors.Is(err, ax.ErrNotFound) {
			return nil
		} else if err != nil {
			return err
		}
	}
	t.change(k).expiry = stamp(at)
	return nil
}

func (t *tx) Due(c context.Context, at time.Time, limit int) ([]string, error) {
	if err := t.check(c); err != nil {
		return nil, err
	}
	// The index only supplies candidates. Validate the current deadline and
	// include each version in the eventual delete's compare-and-set.
	members, err := t.store.provider.DB(c).ZRangeByLex(c, t.base+"due", &redis.ZRangeBy{Min: "-", Max: "[" + stamp(at) + "\xff", Count: int64(limit)}).Result()
	if err != nil {
		return nil, err
	}
	if len(members) == 0 {
		return nil, nil
	}
	keys, args := t.guard()
	for _, member := range members {
		if len(member) < 16 {
			return nil, ax.ErrInvalid
		}
		keys = append(keys, t.base+"v:"+member[16:])
	}
	rows, err := dueRecords.Run(c, t.store.provider.DB(c), keys, args...).Slice()
	if err != nil {
		return nil, err
	}
	if len(rows) != 1+2*len(members) {
		t.invalid = true
		return nil, changed
	}
	var due []string
	for i, m := range members {
		key := t.base + "v:" + m[16:]
		if _, seen := t.versions[key]; !seen {
			t.versions[key] = observation{version: rows[1+2*i].(string)}
		}
		if rows[2+2*i].(string) == m[:16] {
			due = append(due, m[16:])
		}
	}
	return due, nil
}

var dueRecords = rdb.NewScript(guard + `
local out={1}
for i=n+1,#KEYS do
 table.insert(out,redis.call('HGET',KEYS[i],'rev') or '')
 table.insert(out,redis.call('HGET',KEYS[i],'expiry') or '')
end
return out
`)

// Validate the complete read set and key types before the first write.
// All command arguments are passed separately from this fixed script.
var commitScript = rdb.NewScript(guard + `
local function expect(key,kind)
 local typ=redis.call('TYPE',key).ok
 if typ~='none' and typ~=kind then error('authxly: unexpected Redis type') end
end
local rev=ARGV[pos]
local count=tonumber(ARGV[pos+1])
pos=pos+2
local due=k
expect(due,'zset')
for i=1,count do expect(KEYS[n+1+i],'hash') end
local first=n+2+count
for i=first,#KEYS,3 do expect(KEYS[i],'hash');expect(KEYS[i+1],'zset');expect(KEYS[i+2],'zset') end
for i=1,count do
 local row=KEYS[n+1+i]
 local name,del,write,value,expiry=unpack(ARGV,pos,pos+4)
 pos=pos+5
 if del=='1' or expiry~='' then
  local old=redis.call('HGET',row,'expiry')
  if old then redis.call('ZREM',due,old..name) end
 end
 if del=='1' then redis.call('DEL',row) end
 if write=='1' then redis.call('HSET',row,'rev',rev,'value',value) end
 if expiry~='' and redis.call('EXISTS',row)==1 then
  redis.call('HSET',row,'rev',rev,'expiry',expiry)
  redis.call('ZADD',due,0,expiry..name)
 end
end
` + applyQueues + `
return {1}
`)

func (t *tx) commit() (bool, error) {
	keys, args := t.guard()
	keys = append(keys, t.base+"due")
	args = append(args, rand.Text(), len(t.changes))
	for name, v := range t.changes {
		keys = append(keys, t.base+"v:"+name)
		args = append(args, name, v.deleted, v.set, v.value, v.expiry)
	}
	for name, d := range t.queues {
		if len(d.ops) == 0 {
			continue
		}
		key := t.queueKey(name)
		keys = append(keys, key, key+":order", key+":ready")
		args = append(args, len(d.ops))
		for _, op := range d.ops {
			args = append(args, op.kind, op.id, op.data, op.at)
		}
	}
	if len(keys) == len(t.versions)+1 {
		return false, nil
	}
	// A lost reply may follow a committed write. Never replay the script.
	result, err := commitScript.Eval(t.ctx, script.NoRetry(t.store.provider.DB(t.ctx)), keys, args...).Slice()
	if err != nil {
		return false, errors.Join(ax.ErrCommitUnknown, err)
	}
	if len(result) != 1 {
		return false, ax.ErrCommitUnknown
	}
	return result[0] == int64(0), nil
}
