package db

import (
	"context"
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/storebench"
	"github.com/apus-run/authxly/storage/kv"
	"github.com/apus-run/authxly/storetest"
	galadb "github.com/apus-run/gala/components/db"
	"gorm.io/driver/sqlite"
)

func openSQLiteStore(t testing.TB, path string, opts ...Option) (*Store, galadb.Provider) {
	t.Helper()
	p, err := galadb.NewDB(sqlite.Open(path))
	if err != nil {
		t.Fatalf("open sqlite provider: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	s := New(p, opts...)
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
	other := New(provider)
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
		defer func() {
			if recover() == nil {
				t.Fatal("expected panic on nil provider")
			}
		}()
		New(nil)
	})

	p, err := galadb.NewDB(sqlite.Open(filepath.Join(t.TempDir(), "bad.sqlite")))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })

	for _, bad := range []string{"", "1abc", "authxly;drop table x", "a-b", "a$b"} {
		t.Run("table_"+bad, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatalf("expected panic for invalid table %q", bad)
				}
			}()
			New(p, WithTable(bad))
		})
	}
}

func TestSQLiteUpdateRespectsContextCancel(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cancel.sqlite") + "?_journal_mode=WAL&_busy_timeout=5000"
	s, _ := openSQLiteStore(t, path)

	if err := s.Update(t.Context(), func(ax.Tx) error {
		cctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- s.Update(cctx, func(ax.Tx) error { return nil }) }()
		if err := <-done; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("waiting for write gate: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func BenchmarkStore(b *testing.B) {
	s, _ := openSQLiteStore(b, filepath.Join(b.TempDir(), "bench.sqlite")+"?_journal_mode=WAL&_busy_timeout=5000")
	storebench.Run(b, s)
}
