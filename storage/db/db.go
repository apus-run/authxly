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

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/kv"
	"github.com/apus-run/gala/components/db"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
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
	*kv.Store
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
	s.Store = kv.New(driver{s})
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

// View uses a single read-only snapshot on the primary.
func (s *Store) view(ctx context.Context, fn func(kv.Reader) error) error {
	if fn == nil {
		return ax.ErrInvalid
	}
	return s.transaction(ctx, true, func(t *tx) error { return fn(&t.reader) })
}

// Update serializes writes, including creation of previously absent keys.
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
	session := s.provider.DB(ctx, db.WithMaster())
	if session.Error != nil {
		return session.Error
	}
	dialect := session.Dialector.Name()
	opts := sql.TxOptions{ReadOnly: readOnly, Isolation: sql.LevelReadCommitted}
	if readOnly {
		opts.Isolation = sql.LevelRepeatableRead
	}
	if dialect == "sqlite" {
		opts.Isolation = sql.LevelDefault
		if !readOnly {
			select {
			case s.sqliteGate <- struct{}{}:
				defer func() { <-s.sqliteGate }()
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	} else if !readOnly && dialect != "postgres" && dialect != "mysql" {
		opts.Isolation = sql.LevelSerializable
	}
	raw := session.Begin(&opts)
	if raw.Error != nil {
		return raw.Error
	}
	t := &tx{reader{raw: raw, ctx: ctx, table: s.table}}
	defer func() {
		if t.raw != nil {
			t.raw = nil
			if rollback := raw.Rollback().Error; rollback != nil && !errors.Is(rollback, sql.ErrTxDone) {
				err = errors.Join(err, rollback)
			}
		}
	}()
	if !readOnly {
		switch dialect {
		case "postgres":
			if err := raw.Exec("SELECT pg_advisory_xact_lock(?)", s.lockKey).Error; err != nil {
				return err
			}
		case "mysql":
			var id int
			res := raw.Raw(fmt.Sprintf("SELECT id FROM %s WHERE id = 1 FOR UPDATE", s.lockTable())).Scan(&id)
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected == 0 {
				return fmt.Errorf("storage/db: lock sentinel row missing in %s (run Migrate first)", s.lockTable())
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := fn(t); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil || readOnly {
		return err
	}
	t.raw = nil
	if err := raw.Commit().Error; err != nil {
		return errors.Join(ax.ErrCommitUnknown, err)
	}
	return nil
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

type reader struct {
	raw   *gorm.DB
	ctx   context.Context
	table string
}

type tx struct{ reader }

func (x *reader) check(ctx context.Context) error {
	if x.raw == nil {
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

func (x *reader) Get(ctx context.Context, key string) ([]byte, error) {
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

type driver struct{ s *Store }

func (d driver) View(ctx context.Context, fn func(kv.Reader) error) error {
	return d.s.view(ctx, fn)
}
func (d driver) Update(ctx context.Context, fn func(kv.Tx) error) error {
	return d.s.update(ctx, fn)
}
