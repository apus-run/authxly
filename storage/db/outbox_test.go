package db

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
)

// The child commits the consumer's effect, then fails before acknowledging
// the first event. The parent opens the same SQLite file in a fresh process.
func TestOutboxRestart(t *testing.T) {
	const crashExit = 42
	const modeEnv = "AUTHXLY_OUTBOX_CHILD"
	start := time.Unix(1700000000, 0).UTC()
	open := func(t *testing.T, path string) ledger.Ledger {
		store, _ := openSQLiteStore(t, path)
		return ledger.Ledger{Store: store, Issuer: "https://op.example", Now: func() time.Time { return start }}
	}
	if mode := os.Getenv(modeEnv); mode != "" {
		ctx := t.Context()
		l := open(t, "events.db")
		for _, id := range []string{"first", "second"} {
			if err := l.Begin(ctx, id, "session", "proof", "query", start); err != nil {
				t.Fatal(err)
			}
		}
		failed := errors.New("delivery interrupted")
		n, err := l.DeliverEvents(ctx, 2, func(c context.Context, e ax.Event) error {
			if e.Reference != "first" || e.ID == "" {
				t.Fatal("unexpected first event")
			}
			if err := ax.UpdateOnce(c, l.Store, e.ID, func(tx ax.Tx) error {
				return tx.StateTx().Set(c, "processed/first", []byte(e.ID))
			}); err != nil {
				t.Fatal(err)
			}
			if mode == "crash" {
				os.Exit(crashExit)
			}
			return failed
		})
		if n != 0 || !errors.Is(err, failed) {
			t.Fatalf("failure acknowledged: %d, %v", n, err)
		}
		return
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"failure", "crash"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestOutboxRestart$")
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), modeEnv+"="+mode)
			output, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if mode == "crash" {
				if !errors.As(err, &exit) || exit.ExitCode() != crashExit {
					t.Fatalf("child did not reach crash point: %v %s", err, output)
				}
			} else if err != nil {
				t.Fatalf("child: %v %s", err, output)
			}

			ctx := t.Context()
			l := open(t, filepath.Join(dir, "events.db"))
			firstID, err := ax.Get(ctx, l.Store, "processed/first")
			if err != nil || len(firstID) == 0 {
				t.Fatalf("missing durable effect: %v", err)
			}
			unexpected := func(context.Context, ax.Event) error { t.Fatal("unexpected delivery"); return nil }
			if mode == "crash" {
				now := start.Add(30*time.Second - time.Nanosecond)
				l.Now = func() time.Time { return now }
				if n, err := l.DeliverEvents(ctx, 2, unexpected); n != 0 || err != nil {
					t.Fatalf("unexpired lease: %d, %v", n, err)
				}
				now = now.Add(time.Nanosecond)
			}
			var seen []string
			n, err := l.DeliverEvents(ctx, 2, func(c context.Context, e ax.Event) error {
				seen = append(seen, e.Reference)
				if e.Issuer != l.Issuer || e.Kind != ax.EventInteractionStarted || e.ID == "" {
					t.Fatal("event metadata lost")
				}
				if (e.Reference == "first") != (e.ID == string(firstID)) {
					t.Fatal("event identity changed or was reused")
				}
				return ax.UpdateOnce(c, l.Store, e.ID, func(tx ax.Tx) error {
					if e.Reference == "first" {
						t.Fatal("duplicate effect")
					}
					return tx.StateTx().Set(c, "processed/second", []byte(e.ID))
				})
			})
			if err != nil || n != 2 || len(seen) != 2 || seen[0] != "first" || seen[1] != "second" {
				t.Fatalf("recovery: %v, n=%d, err=%v", seen, n, err)
			}
			if _, err := ax.Get(ctx, l.Store, "processed/second"); err != nil {
				t.Fatal(err)
			}
			if n, err := l.DeliverEvents(ctx, 2, unexpected); n != 0 || err != nil {
				t.Fatalf("queue after recovery: %d, %v", n, err)
			}
		})
	}
}

func TestDeadLetterRestart(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "dead.sqlite")
	store, db := openSQLiteStore(t, path)
	const issuer = "https://issuer.example"
	admin, err := ax.NewAdmin(issuer, store)
	if err != nil {
		t.Fatal(err)
	}
	if err := admin.RevokeSession(ctx, "test"); err != nil {
		t.Fatal(err)
	}
	var id string
	boom := errors.New("private")
	worker, err := admin.Worker(ax.WorkerConfig{Retry: ax.RetryPolicy{MaxAttempts: 1}, Deliver: func(_ context.Context, e ax.Event) error { id = e.ID; return boom }})
	if err != nil {
		t.Fatal(err)
	}
	if r, err := worker.RunOnce(ctx); !errors.Is(err, boom) || r.Dead != 1 || r.Events != 0 {
		t.Fatal(r, err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, _ := openSQLiteStore(t, path)
	other, _ := ax.NewAdmin("https://other.example", reopened)
	if err := other.Outbox().Requeue(ctx, id); !errors.Is(err, ax.ErrConflict) {
		t.Fatal(err)
	}
	admin, _ = ax.NewAdmin(issuer, reopened)
	if err := admin.Outbox().Requeue(ctx, id); err != nil {
		t.Fatal(err)
	}
	w, _ := admin.Worker(ax.WorkerConfig{Deliver: func(_ context.Context, e ax.Event) error {
		if e.ID != id || e.Issuer != issuer {
			t.Fatal("event changed")
		}
		return nil
	}})
	if r, err := w.RunOnce(ctx); err != nil || r.Events != 1 {
		t.Fatal(r, err)
	}
}
