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

	"github.com/apus-run/gala/components/db"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	ax "github.com/apus-run/authxly"
)

const (
	defaultTable   = "authxly_kv"
	defaultLockKey = int64(1902457123)
)

// Option configures a Store.
type Option func(*Store)

// WithTable sets the KV table name (defaults to "authxly_kv").
// The name must be a valid ASCII SQL identifier ([A-Za-z_][A-Za-z0-9_]*).
func WithTable(name string) Option {
	return func(s *Store) { s.table = name }
}

// WithLockKey sets the PostgreSQL transaction-scoped advisory lock key used to
// serialize write transactions across absent keys.
func WithLockKey(key int64) Option {
	return func(s *Store) { s.lockKey = key }
}

type kvRecord struct {
	K string `gorm:"column:k;primaryKey"`
	V []byte `gorm:"column:v;not null"`
}

// Store adapts a caller-owned gala/components/db.Provider to authxly.Store.
type Store struct {
	provider   db.Provider
	table      string
	lockKey    int64
	sqliteGate chan struct{}
}

var _ ax.Store = (*Store)(nil)

// New creates an authxly.Store backed by a gala/components/db.Provider.
// The caller retains ownership of the provider lifecycle and must call Migrate
// explicitly before serving traffic.
func New(provider db.Provider, opts ...Option) *Store {
	if provider == nil {
		panic("storage/db: nil gala db provider")
	}
	s := &Store{
		provider:   provider,
		table:      defaultTable,
		lockKey:    defaultLockKey,
		sqliteGate: make(chan struct{}, 1),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	if !validIdentifier(s.table) {
		panic("storage/db: invalid table name")
	}
	return s
}

func validIdentifier(name string) bool {
	if name == "" || len(name) > 63 {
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

func (s *Store) lockTable() string { return s.table + "_lock" }

// Migrate creates the KV table (and sentinel lock row for MySQL) idempotently.
func (s *Store) Migrate(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	session := s.provider.DB(ctx, db.WithMaster())
	if session.Error != nil {
		return session.Error
	}
	switch session.Dialector.Name() {
	case "postgres":
		return session.Exec(fmt.Sprintf(
			"CREATE TABLE IF NOT EXISTS %s (k text PRIMARY KEY, v bytea NOT NULL)",
			s.table,
		)).Error
	case "mysql":
		if err := session.Exec(fmt.Sprintf(
			"CREATE TABLE IF NOT EXISTS %s (k varchar(512) PRIMARY KEY, v longblob NOT NULL)",
			s.table,
		)).Error; err != nil {
			return err
		}
		if err := session.Exec(fmt.Sprintf(
			"CREATE TABLE IF NOT EXISTS %s (id int PRIMARY KEY)",
			s.lockTable(),
		)).Error; err != nil {
			return err
		}
		return session.Exec(fmt.Sprintf(
			"INSERT IGNORE INTO %s (id) VALUES (1)",
			s.lockTable(),
		)).Error
	default:
		return session.Exec(fmt.Sprintf(
			"CREATE TABLE IF NOT EXISTS %s (k text PRIMARY KEY, v blob NOT NULL)",
			s.table,
		)).Error
	}
}

// Get reads a single key from the primary database.
func (s *Store) Get(ctx context.Context, key string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return readValue(s.provider.DB(ctx, db.WithMaster()), s.table, key)
}

// Set writes a key inside a serialized write transaction.
func (s *Store) Set(ctx context.Context, key string, value []byte) error {
	return ax.Update(ctx, s, func(t ax.Tx) error { return t.Set(ctx, key, value) })
}

// Delete removes a key inside a serialized write transaction.
func (s *Store) Delete(ctx context.Context, key string) error {
	return ax.Update(ctx, s, func(t ax.Tx) error { return t.Delete(ctx, key) })
}

// View executes a consistent read-only snapshot without acquiring the write gate.
func (s *Store) View(ctx context.Context, fn func(func(context.Context, string) ([]byte, error)) error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	session := s.provider.DB(ctx, db.WithMaster())
	if session.Error != nil {
		return session.Error
	}
	opts := &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}
	if session.Dialector.Name() == "sqlite" {
		opts = &sql.TxOptions{ReadOnly: true}
	}
	gtx := session.Begin(opts)
	if gtx.Error != nil {
		return gtx.Error
	}
	defer gtx.Rollback()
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
		return readValue(gtx.WithContext(rctx), s.table, k)
	})
}

// BeginTx starts a write transaction serialized across absent keys.
func (s *Store) BeginTx(ctx context.Context) (ax.Tx, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	session := s.provider.DB(ctx, db.WithMaster())
	if session.Error != nil {
		return nil, session.Error
	}
	switch session.Dialector.Name() {
	case "postgres":
		gtx := session.Begin(&sql.TxOptions{Isolation: sql.LevelReadCommitted})
		if gtx.Error != nil {
			return nil, gtx.Error
		}
		if err := gtx.Exec("SELECT pg_advisory_xact_lock(?)", s.lockKey).Error; err != nil {
			gtx.Rollback()
			return nil, err
		}
		return &tx{raw: gtx, ctx: ctx, table: s.table}, nil
	case "mysql":
		gtx := session.Begin(&sql.TxOptions{Isolation: sql.LevelReadCommitted})
		if gtx.Error != nil {
			return nil, gtx.Error
		}
		var id int
		res := gtx.Raw(fmt.Sprintf("SELECT id FROM %s WHERE id = 1 FOR UPDATE", s.lockTable())).Scan(&id)
		if res.Error != nil {
			gtx.Rollback()
			return nil, res.Error
		}
		if res.RowsAffected == 0 {
			gtx.Rollback()
			return nil, fmt.Errorf("storage/db: lock sentinel row missing in %s (run Migrate first)", s.lockTable())
		}
		return &tx{raw: gtx, ctx: ctx, table: s.table}, nil
	case "sqlite":
		select {
		case s.sqliteGate <- struct{}{}: // acquire write gate
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		release := func() { <-s.sqliteGate }
		if err := ctx.Err(); err != nil {
			release()
			return nil, err
		}
		gtx := session.Begin(&sql.TxOptions{})
		if gtx.Error != nil {
			release()
			return nil, gtx.Error
		}
		return &tx{raw: gtx, ctx: ctx, table: s.table, unlock: release}, nil
	default:
		gtx := session.Begin(&sql.TxOptions{Isolation: sql.LevelSerializable})
		if gtx.Error != nil {
			return nil, gtx.Error
		}
		return &tx{raw: gtx, ctx: ctx, table: s.table}, nil
	}
}

func readValue(db *gorm.DB, table, key string) ([]byte, error) {
	var rec kvRecord
	err := db.Table(table).Select("v").Where("k = ?", key).Take(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ax.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if rec.V == nil {
		return []byte{}, nil
	}
	return bytes.Clone(rec.V), nil
}

type tx struct {
	raw    *gorm.DB
	ctx    context.Context
	table  string
	unlock func()
	done   bool
}

func (x *tx) release() {
	if x.unlock != nil {
		u := x.unlock
		x.unlock = nil
		u()
	}
}

func (x *tx) check(ctx context.Context) error {
	if x.done {
		return sql.ErrTxDone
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
	if ctx == nil {
		ctx = x.ctx
	}
	return readValue(x.raw.WithContext(ctx), x.table, key)
}

func (x *tx) Set(ctx context.Context, key string, value []byte) error {
	if err := x.check(ctx); err != nil {
		return err
	}
	if ctx == nil {
		ctx = x.ctx
	}
	val := bytes.Clone(value)
	if val == nil {
		val = []byte{}
	}
	return x.raw.WithContext(ctx).Table(x.table).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "k"}},
			DoUpdates: clause.AssignmentColumns([]string{"v"}),
		}).
		Create(&kvRecord{K: key, V: val}).Error
}

func (x *tx) Delete(ctx context.Context, key string) error {
	if err := x.check(ctx); err != nil {
		return err
	}
	if ctx == nil {
		ctx = x.ctx
	}
	return x.raw.WithContext(ctx).Table(x.table).Where("k = ?", key).Delete(&kvRecord{}).Error
}

func (x *tx) Commit() error {
	if x.done {
		return sql.ErrTxDone
	}
	if err := x.ctx.Err(); err != nil {
		_ = x.Rollback()
		return err
	}
	x.done = true
	defer x.release()
	return x.raw.Commit().Error
}

func (x *tx) Rollback() error {
	if x.done {
		return sql.ErrTxDone
	}
	x.done = true
	defer x.release()
	return x.raw.Rollback().Error
}
