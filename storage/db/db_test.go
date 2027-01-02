package db

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	galadb "github.com/apus-run/gala/components/db"
	"gorm.io/driver/mysql"
	"gorm.io/driver/sqlite"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/storebench"
	"github.com/apus-run/authxly/storage/kv"
	"github.com/apus-run/authxly/storetest"
)

func openSQLiteStore(t testing.TB, path string, opts ...Option) (*Store, galadb.Provider) {
	t.Helper()
	p, err := galadb.NewDB(sqlite.Open(path))
	if err != nil {
		t.Fatalf("open sqlite provider: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	s, err := New(p, opts...)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Migrate(t.Context()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return s, p
}

func TestSQLiteContract(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authxly.sqlite") + "?_journal_mode=WAL&_busy_timeout=5000"
	s, p := openSQLiteStore(t, path)

	storetest.Run(t, func() ax.Store { return kv.Namespace(s, rand.Text()) })

	if err := s.Update(t.Context(), func(tx ax.Tx) error { return tx.StateTx().Set(t.Context(), "persist", []byte("yes")) }); err != nil {
		t.Fatalf("set persist: %v", err)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("close provider: %v", err)
	}

	reopened, _ := openSQLiteStore(t, path)
	got, err := ax.Get(t.Context(), reopened, "persist")
	if err != nil || string(got) != "yes" {
		t.Fatalf("reopen get = %q, %v", got, err)
	}
}

func TestCustomTableAndView(t *testing.T) {
	path := filepath.Join(t.TempDir(), "view.sqlite") + "?_journal_mode=WAL&_busy_timeout=5000"
	custom, provider := openSQLiteStore(t, path, WithTable("custom_oauth_kv"))
	other, err := New(provider)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if err := other.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := custom.Update(ctx, func(tx ax.Tx) error { return tx.StateTx().Set(ctx, "key", []byte("value")) }); err != nil {
		t.Fatal(err)
	}
	if got, err := ax.Get(ctx, custom, "key"); err != nil || string(got) != "value" {
		t.Fatal("custom table read", err)
	}
	if _, err := ax.Get(ctx, other, "key"); !errors.Is(err, ax.ErrNotFound) {
		t.Fatal("custom table leaked into default table", err)
	}
}

func TestRejectInvalidConfig(t *testing.T) {
	t.Run("nil provider", func(t *testing.T) {
		if s, err := New(nil); s != nil || !errors.Is(err, ax.ErrInvalid) {
			t.Fatalf("invalid configuration: %v %v", s, err)
		}
	})

	p, err := galadb.NewDB(sqlite.Open(filepath.Join(t.TempDir(), "bad.sqlite")))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })

	for _, bad := range []string{"", "1abc", "authxly;drop table x", "a-b", "a$b"} {
		t.Run("table_"+bad, func(t *testing.T) {
			if s, err := New(p, WithTable(bad)); s != nil || !errors.Is(err, ax.ErrInvalid) {
				t.Fatalf("invalid configuration: %v %v", s, err)
			}
		})
	}
}

func TestMySQLContract(t *testing.T) {
	dsn := os.Getenv("AUTHXLY_MYSQL_DSN")
	if dsn == "" {
		t.Skip("set AUTHXLY_MYSQL_DSN to a disposable MySQL database")
	}
	p, err := galadb.NewDB(mysql.Open(dsn))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	s, err := New(p, WithTable("contract_"+strings.ToLower(rand.Text())))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	storetest.Run(t, func() ax.Store { return kv.Namespace(s, rand.Text()) })
}

func BenchmarkStore(b *testing.B) {
	s, _ := openSQLiteStore(b, filepath.Join(b.TempDir(), "bench.sqlite")+"?_journal_mode=WAL&_busy_timeout=5000")
	storebench.Run(b, s)
}

func TestMigrateRejectsLegacyLayout(t *testing.T) {
	p, err := galadb.NewDB(sqlite.Open(filepath.Join(t.TempDir(), "legacy.db")))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	db := p.DB(t.Context())
	if err := db.Exec("CREATE TABLE authxly_kv(k text primary key,v blob not null)").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("INSERT INTO authxly_kv VALUES ('checkpoint','frozen')").Error; err != nil {
		t.Fatal(err)
	}
	legacy, err := New(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := legacy.Migrate(t.Context()); err == nil {
		t.Fatal("legacy layout silently reused")
	}
	var checkpoint string
	if err := db.Raw("SELECT v FROM authxly_kv WHERE k='checkpoint'").Row().Scan(&checkpoint); err != nil || checkpoint != "frozen" {
		t.Fatal(checkpoint, err)
	}
}

func TestSingleKeyContention(t *testing.T) {
	s, _ := openSQLiteStore(t, filepath.Join(t.TempDir(), "contention.sqlite")+"?_journal_mode=WAL&_busy_timeout=5000")
	ctx := t.Context()
	var group sync.WaitGroup
	for range 4 {
		group.Go(func() {
			for range 50 {
				if err := s.Update(ctx, func(tx ax.Tx) error {
					b, err := tx.State().Get(ctx, "shared")
					if errors.Is(err, ax.ErrNotFound) {
						b = []byte{0}
					} else if err != nil {
						return err
					}
					b[0]++
					return tx.StateTx().Set(ctx, "shared", b)
				}); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	group.Wait()
	if got, err := ax.Get(ctx, s, "shared"); err != nil || len(got) != 1 || got[0] != 200 {
		t.Fatal(got, err)
	}
}
