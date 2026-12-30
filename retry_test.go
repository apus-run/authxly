package authxly_test

import (
	"context"
	"errors"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/memory"
	"github.com/apus-run/authxly/storetest"
)

func TestRetryDiscardsCandidate(t *testing.T) {
	ctx := t.Context()
	t.Run("refresh-revoked", func(t *testing.T) {
		l := ax.Ledger{Store: memory.New()}
		seedGrant(t, ctx, l, "p", "code", "sid", "alice", "app", time.Now())
		ok, err := l.PublishWithRefresh(ctx, ax.RefreshIssue{GrantID: "code", SessionRef: "sid", FamilyID: "family", AccessHash: "at", RefreshHash: "rt", TTL: time.Hour})
		if err != nil || !ok {
			t.Fatal(err)
		}
		retry := ax.Ledger{Store: storetest.RetryOnce(l.Store, func() error { return l.RevokeGrant(ctx, "code") })}
		got, ok, err := retry.RotateRefresh(ctx, ax.Rotation{RefreshHash: "rt", NextRefreshHash: "next", AccessHash: "new", TTL: time.Hour, ClientID: "app"})
		if err != nil || ok || got.ID != "" || got.FamilyID != "" {
			t.Fatal("stale rotation", err)
		}
		if committed, err := l.Committed(ctx, "token", "new"); err != nil || committed {
			t.Fatal("stale access persisted", err)
		}
	})
	t.Run("device-expired", func(t *testing.T) {
		now := time.Now()
		l := ax.Ledger{Store: memory.New(), Now: func() time.Time { return now }}
		cl := registerTestClient(t, l, "tv", ax.GrantTypeDeviceCode)
		if err := l.BeginDevice(ctx, "dev", "BCDF-GHJK", cl, "api", []string{"read"}, time.Minute, time.Second); err != nil {
			t.Fatal(err)
		}
		if ok, err := l.ApproveDevice(ctx, "BCDF-GHJK", "alice", "sid"); err != nil || !ok {
			t.Fatal(err)
		}
		l.Store = storetest.RetryOnce(l.Store, func() error { now = now.Add(time.Minute); return nil })
		checks := 0
		result, err := l.PollDeviceChecked(ctx, "dev", "tv", "at", time.Minute, func(ax.DeviceStatus, ax.Grant) error { checks++; return nil })
		if err != nil || result.Status != ax.DeviceExpired || result.Grant.ID != "" || checks != 1 {
			t.Fatalf("poll=%s checks=%d err=%v", result.Status, checks, err)
		}
	})
	t.Run("queue-claimed", func(t *testing.T) {
		l := ax.Ledger{Store: memory.New()}
		if err := l.Begin(ctx, "p", "sid", "proof", "q", time.Now()); err != nil {
			t.Fatal(err)
		}
		delivered := 0
		send := func(context.Context, ax.Event) error { delivered++; return nil }
		other := ax.Ledger{Store: storetest.RetryOnce(l.Store, func() error {
			_, err := l.DeliverEvents(ctx, 1, send)
			return err
		})}
		n, err := other.DeliverEvents(ctx, 1, send)
		if n != 0 || err != nil || delivered != 1 {
			t.Fatalf("stale claim: n=%d delivered=%d err=%v", n, delivered, err)
		}
	})
	t.Run("cleanup-already-completed", func(t *testing.T) {
		now := time.Now()
		l := ax.Ledger{Store: memory.New(), Now: func() time.Time { return now }}
		if err := l.Begin(ctx, "expired", "sid", "proof", "q", now.Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
		total := 0
		other := l
		other.Store = storetest.RetryOnce(l.Store, func() error {
			if total > 0 {
				return nil
			}
			n, err := l.Cleanup(ctx, 1)
			total += n
			return err
		})
		if n, err := other.Cleanup(ctx, 1); err != nil || n != 0 || total != 1 {
			t.Fatalf("cleanup counted a discarded attempt: %d/%d, %v", n, total, err)
		}
	})
	t.Run("client-revision", func(t *testing.T) {
		l := ax.Ledger{Store: storetest.RetryOnce(memory.New(), nil)}
		v := registerTestClient(t, l, "app", ax.GrantTypeClientCredentials)
		next, err := l.SaveClient(ctx, v)
		if err != nil || next.Revision == v.Revision {
			t.Fatalf("retry changed the expected revision: %v", err)
		}
		if _, err := l.SaveClient(ctx, v); !errors.Is(err, ax.ErrConflict) {
			t.Fatalf("stale revision: %v", err)
		}
	})
}

func TestUnknownLogoutResult(t *testing.T) {
	ctx := t.Context()
	l := ax.Ledger{Store: memory.New()}
	if err := l.BeginLogoutConfirm(ctx, "confirm", "sid", "alice", "browser", "proof", "app", "https://rp.example/bye", "state", time.Now()); err != nil {
		t.Fatal(err)
	}
	l.Store = &commitFailStore{Store: l.Store, commitErr: ax.ErrDenied, commitOK: true}
	got, err := l.ConfirmLogout(ctx, "confirm", "sid", "browser", "proof", time.Now())
	if !errors.Is(err, ax.ErrCommitUnknown) || got != (ax.LogoutState{}) {
		t.Fatal("ambiguous logout exposed confirmation", err)
	}
	if pending, err := l.LogoutPending(ctx, "sid"); err != nil || !pending {
		t.Fatal("missing pending logout", err)
	}
}

type invalidSnapshot struct{ ax.Store }

func (s invalidSnapshot) View(ctx context.Context, fn func(ax.Reader) error) error {
	if err := s.Store.View(ctx, fn); err != nil {
		return err
	}
	return ax.ErrConflict
}

func TestReadDiscardsInvalidSnapshot(t *testing.T) {
	ctx := t.Context()
	l := ax.Ledger{Store: memory.New()}
	registerTestClient(t, l, "app", ax.GrantTypeAuthorizationCode)
	l.Store = invalidSnapshot{l.Store}
	for _, key := range []string{"client/app", "missing"} {
		if data, err := ax.Get(ctx, l.Store, key); !errors.Is(err, ax.ErrConflict) || data != nil {
			t.Fatalf("%s: discarded snapshot returned data or hid conflict: %v", key, err)
		}
	}
	if v, found, err := l.LookupClient(ctx, "app"); !errors.Is(err, ax.ErrConflict) || found || v.ID != "" {
		t.Fatal("discarded registration visible", err)
	}
}

type cleanupFailure struct {
	ax.Store
	cause error
}

func (s cleanupFailure) Update(ctx context.Context, fn func(ax.Tx) error) error {
	err := s.Store.Update(ctx, fn)
	return errors.Join(err, s.cause)
}

func TestRetryOnceRequiresCleanRollback(t *testing.T) {
	failure := errors.New("rollback cleanup failed")
	store := cleanupFailure{memory.New(), failure}
	attempts := 0
	err := storetest.RetryOnce(store, nil).Update(t.Context(), func(tx ax.Tx) error {
		attempts++
		return tx.Set(t.Context(), "test", []byte("value"))
	})
	if !errors.Is(err, failure) || attempts != 1 {
		t.Fatalf("attempts=%d, error=%v", attempts, err)
	}
	if _, err := ax.Get(t.Context(), store, "test"); !errors.Is(err, ax.ErrNotFound) {
		t.Fatalf("unexpected persisted value: %v", err)
	}
}
