// Package db implements authxly.Store on top of gala/components/db.Provider.
//
// It reuses Gala's GORM connection management, dialect abstraction, error
// translation, parameterized logging, and master/replica routing to support
// PostgreSQL, MySQL, and SQLite through one thin adapter.
package db

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/apus-run/gala/components/db"
	mysql "github.com/go-sql-driver/mysql"
	"gorm.io/gorm"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/check"
	"github.com/apus-run/authxly/storage/kv"
)

const defaultTable = "authxly_kv"

// Option configures a Store.
type Option func(*Store)

// WithTable sets the KV table name (defaults to "authxly_kv").
// Use at most 48 ASCII characters in a valid SQL identifier ([A-Za-z_][A-Za-z0-9_]*).
func WithTable(name string) Option {
	return func(s *Store) { s.table = name }
}

// Store adapts a caller-owned gala/components/db.Provider to authxly.Store.
type Store struct {
	*kv.Store
	publishing   sync.Map
	sqliteWriter chan struct{}
	provider     db.Provider
	table        string
}

var _ ax.Store = (*Store)(nil)

// New creates an authxly.Store backed by a gala/components/db.Provider.
// The caller retains ownership of the provider lifecycle and must call Migrate
// explicitly before serving traffic.
func New(provider db.Provider, opts ...Option) (*Store, error) {
	if check.Nil(provider) {
		return nil, fmt.Errorf("storage/db: nil gala db provider: %w", ax.ErrInvalid)
	}
	s := &Store{
		provider:     provider,
		table:        defaultTable,
		sqliteWriter: make(chan struct{}, 1),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	if !validIdentifier(s.table) {
		return nil, fmt.Errorf("storage/db: invalid table name: %w", ax.ErrInvalid)
	}
	var err error
	s.Store, err = kv.New(driver{s})
	if err != nil {
		return nil, err
	}
	return s, nil
}

func validIdentifier(name string) bool {
	if name == "" || len(name) > 48 {
		return false
	}
	for i := range len(name) {
		c := name[i]
		letter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		digit := c >= '0' && c <= '9'
		if i == 0 && !letter {
			return false
		}
		if !letter && !digit {
			return false
		}
	}
	return true
}

// Migrate provisions an empty v0.8 partition. Existing v0.7 tables must
// be moved offline first. Never silently mix two storage layouts.
func (s *Store) Migrate(ctx context.Context) error {
	if ctx == nil {
		return ax.ErrInvalid
	}
	g := s.provider.DB(ctx, db.WithMaster())
	if g.Error != nil {
		return g.Error
	}
	key, blob := "text", "blob"
	mysqlDialect := g.Dialector.Name() == "mysql"
	switch g.Dialector.Name() {
	case "postgres":
		blob = "bytea"
	case "mysql":
		key, blob = "varbinary(1024)", "longblob"
	case "sqlite":
	default:
		return fmt.Errorf("storage/db: unsupported dialect %s", g.Dialector.Name())
	}
	indexes := ""
	if mysqlDialect {
		indexes = ", index due (ns,expires,k)"
	}
	ddl := fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s (ns %s NOT NULL,k %s NOT NULL,v %s NOT NULL,expires bigint,PRIMARY KEY(ns,k)%s)", s.table, key, key, blob, indexes)
	if err := g.Exec(ddl).Error; err != nil {
		return err
	}
	if err := g.Exec("SELECT ns, expires FROM " + s.table + " WHERE 1=0").Error; err != nil {
		return fmt.Errorf("storage/db: expected v0.8 schema: %w", err)
	}
	indexes = ""
	if mysqlDialect {
		indexes = ", index ready(ns,q,seq), index scheduled(ns,q,ready,seq)"
	}
	ddl = fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s_order (ns %s NOT NULL,q %s NOT NULL,tail bigint NOT NULL,PRIMARY KEY(ns,q))", s.table, key, key)
	if err := g.Exec(ddl).Error; err != nil {
		return err
	}
	ddl = fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s_jobs (seq bigint NOT NULL,ns %s NOT NULL,q %s NOT NULL,id varchar(64) NOT NULL UNIQUE,v %s NOT NULL,ready bigint NOT NULL,owner varchar(64) NOT NULL,lease_until bigint NOT NULL,PRIMARY KEY(ns,q,seq)%s)", s.table, key, key, blob, indexes)
	if err := g.Exec(ddl).Error; err != nil {
		return err
	}
	if !mysqlDialect {
		for _, statement := range []string{
			"CREATE INDEX IF NOT EXISTS " + s.table + "_due ON " + s.table + "(ns,expires,k) WHERE expires IS NOT NULL",
			"CREATE INDEX IF NOT EXISTS " + s.table + "_ready ON " + s.table + "_jobs(ns,q,seq)",
			"CREATE INDEX IF NOT EXISTS " + s.table + "_scheduled ON " + s.table + "_jobs(ns,q,ready,seq)",
		} {
			if err := g.Exec(statement).Error; err != nil {
				return err
			}
		}
	}
	return nil
}

type driver struct{ s *Store }

// Keep one database transaction for the bounded expiry scan and delete.
func (driver) SingleExpiryBatch() bool { return true }

func (d driver) View(ctx context.Context, ns string, fn func(kv.Reader) error) error {
	_, err := d.transaction(ctx, ns, nil, func(t *tx) error { return fn(&t.reader) })
	return err
}

func (d driver) Update(ctx context.Context, ns string, fn func(kv.Tx) error) error {
	var write publication
	return kv.Retry(ctx, func() (bool, error) {
		return d.transaction(ctx, ns, &write, func(t *tx) error { return fn(t) })
	})
}

// Detect driver errors at their source. Never classify an arbitrary callback
// error as a serialization abort, even if it wraps an SQL error.
func conflict(err error) bool {
	var state interface{ SQLState() string }
	var my *mysql.MySQLError

	switch {
	case errors.As(err, &state):
		return state.SQLState() == "40001" || state.SQLState() == "40P01"
	case errors.As(err, &my):
		return my.Number == 1213 || my.Number == 1205
	}
	return sqliteConflict(err)
}

func (d driver) transaction(ctx context.Context, ns string, write *publication, fn func(*tx) error) (retry bool, err error) {
	ro := write == nil
	reserved := !ro && write.hot != nil
	if reserved {
		release, err := d.s.reserve(ctx, *write.hot)
		if err != nil {
			return false, err
		}
		defer release()
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	session := d.s.provider.DB(ctx, db.WithMaster())
	if session.Error != nil {
		return false, session.Error
	}
	dialect := session.Dialector.Name()
	// A callback sees a repeatable snapshot without holding write locks.
	// At publication revalidate its observations in a fresh publication
	// transaction, including reads that returned no row.
	isolation := sql.LevelRepeatableRead
	if dialect == "sqlite" {
		isolation = sql.LevelDefault
	}
	g := session.Begin(&sql.TxOptions{Isolation: isolation, ReadOnly: true})
	if g.Error != nil {
		return false, g.Error
	}
	t := &tx{reader: reader{ctx: ctx, raw: g, table: d.s.table, ns: ns, dialect: dialect}}
	if !ro {
		t.changes = make(map[string]*change)
		t.reads = make(map[string][]byte)
	}
	var sqliteWriter bool
	defer func() {
		if t.raw != nil {
			rollback := t.raw.Rollback().Error
			t.raw = nil
			if rollback != nil && !errors.Is(rollback, sql.ErrTxDone) {
				retry = false
				err = errors.Join(err, rollback)
			}
		}
		// Releasing earlier can wake another writer while SQL still owns the lock.
		if sqliteWriter {
			<-d.s.sqliteWriter
		}
	}()
	if err := fn(t); err != nil {
		if !ro && t.abort != nil && err == t.abort {
			return true, nil
		}
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if t.abort != nil {
		if ro {
			return false, t.abort
		}
		return true, nil
	}
	if ro || len(t.changes)+len(t.ops) == 0 {
		return false, nil
	}
	t.raw = nil
	if err := g.Rollback().Error; err != nil {
		return false, err
	}
	if !reserved && len(t.changes) == 1 && len(t.ops) == 0 {
		for key := range t.changes {
			k := recordKey{ns, key}
			release, err := d.s.reserve(ctx, k)
			if err != nil {
				return false, err
			}
			defer release()
			write.hot = &k
		}
	}
	// SQLite permits one writer per database. Queue only publication for
	// this Store, after releasing the snapshot connection and before acquiring
	// another. The database still arbitrates writers from other stores/processes.
	if dialect == "sqlite" {
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case d.s.sqliteWriter <- struct{}{}:
			sqliteWriter = true
		}
		if err := ctx.Err(); err != nil {
			return false, err
		}
	}
	isolation = sql.LevelSerializable
	if dialect == "postgres" {
		isolation = sql.LevelReadCommitted
	}
	if dialect == "sqlite" {
		isolation = sql.LevelDefault
	}
	g = session.Begin(&sql.TxOptions{Isolation: isolation})
	if g.Error != nil {
		return false, g.Error
	}
	t.raw = g
	if dialect == "sqlite" {
		// Take SQLite's native reserved lock before validating, avoiding a
		// deferred read-to-write upgrade after another connection commits.
		if err := g.Exec("UPDATE " + t.table + " SET v=v WHERE 0").Error; err != nil {
			if conflict(err) {
				return true, nil
			}
			return false, err
		}
	}
	if dialect == "mysql" {
		if err := t.guardAppends(ctx); err != nil {
			if conflict(err) {
				return true, nil
			}
			return false, err
		}
	}
	if dialect == "postgres" {
		if err := t.guardKeys(ctx); err != nil {
			if conflict(err) {
				return true, nil
			}
			return false, err
		}
	}
	valid, err := t.validate(ctx)
	if err == nil && !valid {
		return true, nil
	}
	if err == nil {
		err = t.flush(ctx)
	}
	if err != nil {
		if err == errChanged || conflict(err) {
			return true, nil
		}
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	t.raw = nil
	if err := g.Commit().Error; err != nil {
		if dialect == "postgres" && conflict(err) {
			return true, nil
		}
		return false, errors.Join(ax.ErrCommitUnknown, err)
	}
	return false, nil
}

var errChanged = errors.New("storage/db: snapshot changed")

type reader struct {
	ctx                context.Context
	raw                *gorm.DB
	table, ns, dialect string
	abort              error
}

func (r *reader) check(ctx context.Context) error {
	if r.raw == nil {
		return sql.ErrTxDone
	}
	if ctx == nil {
		return ax.ErrInvalid
	}
	if err := r.ctx.Err(); err != nil {
		return err
	}
	return ctx.Err()
}

// Begin already bound this session to the transaction context. Avoid a
// second GORM statement clone unless the caller supplied another context.
// Context implementations can contain non-comparable values.
func (r *reader) session(ctx context.Context) *gorm.DB {
	if reflect.ValueOf(ctx).Comparable() && r.raw.Statement.Context == ctx {
		return r.raw
	}
	return r.raw.WithContext(ctx)
}

func (r *reader) dbErr(err error) error {
	if conflict(err) {
		r.abort = fmt.Errorf("storage/db: serialization aborted: %w", err)
		return r.abort
	}
	return err
}

func (r *reader) Get(ctx context.Context, k string) ([]byte, error) {
	if err := r.check(ctx); err != nil {
		return nil, err
	}
	var v []byte
	err := r.session(ctx).Raw("SELECT v FROM "+r.table+" WHERE ns=? AND k=?", r.ns, k).Row().Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ax.ErrNotFound
	}
	return v, r.dbErr(err)
}

// Buffer writes until the callback has succeeded. SQLite can only publish one
// writer at a time, but a stalled callback never holds a SQLite write lock.
type change struct {
	data         []byte
	set, deleted bool
	deadline     *int64
}

type tx struct {
	queueReads map[string]bool
	reads      map[string][]byte
	checks     []func(context.Context) error
	ops        []jobOp
	reader
	changes map[string]*change
}

func (t *tx) change(k string) *change {
	v := t.changes[k]
	if v == nil {
		v = &change{}
		t.changes[k] = v
	}
	return v
}

func (t *tx) Get(ctx context.Context, k string) ([]byte, error) {
	if err := t.check(ctx); err != nil {
		return nil, err
	}
	if v := t.changes[k]; v != nil {
		if v.set {
			return bytes.Clone(v.data), nil
		}
		if v.deleted {
			return nil, ax.ErrNotFound
		}
	}
	// Reuse the immutable snapshot retained for commit validation. A nil
	// entry denotes absence, distinct from a present zero-length value.
	if prior, ok := t.reads[k]; ok {
		if prior == nil {
			return nil, ax.ErrNotFound
		}
		return bytes.Clone(prior), nil
	}
	b, err := t.reader.Get(ctx, k)
	if err == nil || errors.Is(err, ax.ErrNotFound) {
		if err == nil {
			t.reads[k] = append([]byte{}, b...)
		} else {
			t.reads[k] = nil
		}
	}
	return b, err
}

func (t *tx) Set(ctx context.Context, k string, b []byte) error {
	if err := t.check(ctx); err != nil {
		return err
	}
	v := t.change(k)
	v.set = true
	v.data = append([]byte{}, b...)
	return nil
}

func (t *tx) Delete(ctx context.Context, k string) error {
	if err := t.check(ctx); err != nil {
		return err
	}
	t.changes[k] = &change{deleted: true}
	return nil
}

func (t *tx) Expire(ctx context.Context, k string, at time.Time) error {
	if err := t.check(ctx); err != nil {
		return err
	}
	if v := t.changes[k]; v == nil || !v.set {
		if _, err := t.Get(ctx, k); errors.Is(err, ax.ErrNotFound) {
			return nil
		} else if err != nil {
			return err
		}
	}
	n := at.UnixNano()
	t.change(k).deadline = &n
	return nil
}

func (t *tx) flush(ctx context.Context) error {
	g := t.session(ctx)
	for _, k := range slices.Sorted(maps.Keys(t.changes)) {
		v := t.changes[k]
		if v.deleted {
			if err := g.Exec("DELETE FROM "+t.table+" WHERE ns=? AND k=?", t.ns, k).Error; err != nil {
				return t.dbErr(err)
			}
		}
		if v.set {
			upsert := " ON CONFLICT(ns,k) DO UPDATE SET v=excluded.v"
			if t.dialect == "mysql" {
				upsert = " ON DUPLICATE KEY UPDATE v=VALUES(v)"
			}
			if v.deadline != nil {
				if t.dialect == "mysql" {
					upsert += ",expires=VALUES(expires)"
				} else {
					upsert += ",expires=excluded.expires"
				}
			}
			q := "INSERT INTO " + t.table + " (ns,k,v,expires) VALUES (?,?,?,?)" + upsert
			if err := g.Exec(q, t.ns, k, v.data, v.deadline).Error; err != nil {
				return t.dbErr(err)
			}
		} else if v.deadline != nil {
			if err := g.Exec("UPDATE "+t.table+" SET expires=? WHERE ns=? AND k=?", *v.deadline, t.ns, k).Error; err != nil {
				return t.dbErr(err)
			}
		}
	}
	clear(t.changes)
	return t.flushJobs(ctx)
}

func (t *tx) Due(ctx context.Context, at time.Time, n int) ([]string, error) {
	if err := t.check(ctx); err != nil {
		return nil, err
	}
	find := func(c context.Context, lock bool) ([]string, error) {
		var keys []string
		q := "SELECT k FROM " + t.table + " WHERE ns=? AND expires<=? ORDER BY expires,k LIMIT ?"
		if lock && t.dialect != "sqlite" {
			q += " FOR UPDATE SKIP LOCKED"
		}
		err := t.session(c).Raw(q, t.ns, at.UnixNano(), n).Scan(&keys).Error
		return keys, t.dbErr(err)
	}
	keys, err := find(ctx, false)
	if err != nil {
		return nil, err
	}
	t.checks = append(t.checks, func(c context.Context) error {
		current, err := find(c, true)
		if err == nil && !slices.Equal(current, keys) {
			return errChanged
		}
		return err
	})
	return keys, nil
}

func (t *tx) validate(ctx context.Context) (bool, error) {
	if len(t.reads) > 0 {
		keys := slices.Sorted(maps.Keys(t.reads))
		// Chunk large cleanup read sets to stay below bind-variable limits.
		for group := range slices.Chunk(keys, 500) {
			rows, err := t.session(ctx).Raw("SELECT k,v FROM "+t.table+" WHERE ns=? AND k IN ? ORDER BY k", t.ns, group).Rows()
			if err != nil {
				return false, err
			}
			ok, err := t.matches(rows, group)
			if !ok || err != nil {
				return false, err
			}
		}
	}
	for _, check := range t.checks {
		if err := check(ctx); err != nil {
			return false, err
		}
	}
	return true, nil
}

func (t *tx) matches(rows *sql.Rows, keys []string) (bool, error) {
	defer rows.Close()
	for rows.Next() {
		var k string
		var b []byte
		if err := rows.Scan(&k, &b); err != nil {
			return false, err
		}
		if t.reads[k] == nil || !bytes.Equal(t.reads[k], b) {
			return false, nil
		}
		delete(t.reads, k)
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	for _, k := range keys {
		if t.reads[k] != nil {
			return false, nil
		}
	}
	return true, nil
}
