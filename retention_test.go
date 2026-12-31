package authxly_test

import (
	"context"
	"errors"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/storage/memory"
)

func TestParticipantRetention(t *testing.T) {
	ctx := t.Context()
	now := time.Unix(1800000000, 0)
	l := ledger.Ledger{Store: memory.New(), Issuer: "https://op.example", Now: func() time.Time { return now }}
	for _, id := range []string{"long", "short"} {
		seedGrant(t, ctx, l, "pending-"+id, id, "session", "alice", id, now)
		ttl := 24 * time.Hour
		if id == "long" {
			ttl = 30 * 24 * time.Hour
		}
		if ok, err := l.PublishWithRefresh(ctx, ledger.RefreshIssue{GrantID: ax.GrantID(id), SessionRef: "session", AccessHash: "at-" + id, RefreshHash: "rt-" + id, FamilyID: ax.FamilyID(id), TTL: ttl}); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	now = now.Add(24 * time.Hour)
	if _, err := l.Cleanup(ctx, 100); err != nil {
		t.Fatal(err)
	}
	if ok, err := l.Committed(ctx, "grant", "short"); ok || err != nil {
		t.Fatal("short grant retained", err)
	}
	if _, err := ax.Get(ctx, l.Store, "sp/session"); err != nil {
		t.Fatal("participants expired too soon", err)
	}
	now = now.Add(29 * 24 * time.Hour)
	if _, err := l.Cleanup(ctx, 100); err != nil {
		t.Fatal(err)
	}
	if _, err := ax.Get(ctx, l.Store, "sp/session"); !errors.Is(err, ax.ErrNotFound) {
		t.Fatal("orphaned session participants", err)
	}
}

func TestLogoutRetention(t *testing.T) {
	ctx := t.Context()
	now := time.Unix(1800000000, 0)
	l := ledger.Ledger{Store: memory.New(), Now: func() time.Time { return now }}
	if err := l.RevokeSession(ctx, "sid"); err != nil {
		t.Fatal(err)
	}
	if _, err := l.RetryLogouts(ctx, 10, func(context.Context, ax.SessionRef) error { return nil }); err != nil {
		t.Fatal(err)
	}
	now = now.Add(31 * 24 * time.Hour)
	if _, err := l.Cleanup(ctx, 100); err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{"e/logout/sid/pending", "e/logout/sid/ended", "logout_pending/sid", "logout/sid"} {
		if _, err := ax.Get(ctx, l.Store, marker); !errors.Is(err, ax.ErrNotFound) {
			t.Error("leaked", marker, err)
		}
	}
	if ok, err := l.Committed(ctx, "revoke_session", "sid"); err != nil || !ok {
		t.Fatal("revocation barrier lost", err)
	}
}

func TestStoreEventRecording(t *testing.T) {
	ctx := t.Context()
	s := memory.New()
	a, _ := ax.NewAdmin("https://op.example", s)
	b, _ := ax.NewAdmin("https://op.example", s)
	if err := a.RevokeSession(ctx, "before"); err != nil {
		t.Fatal(err)
	}
	if err := a.Outbox().SetEventRecording(ctx, false); err != nil {
		t.Fatal(err)
	}
	if err := b.RevokeSession(ctx, "silent"); err != nil {
		t.Fatal(err)
	}
	if pending, err := a.LogoutPending(ctx, "silent"); err != nil || !pending {
		t.Fatal(pending, err)
	}
	if q, err := b.Outbox().Status(ctx); err != nil || q.Pending != 1 {
		t.Fatal(q, err)
	}
	if err := b.Outbox().SetEventRecording(ctx, true); err != nil {
		t.Fatal(err)
	}
	if err := a.RevokeSession(ctx, "after"); err != nil {
		t.Fatal(err)
	}
	var ids []string
	w, err := b.Worker(ax.WorkerConfig{Deliver: func(_ context.Context, e ax.Event) error { ids = append(ids, e.Reference); return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if r, err := w.RunOnce(ctx); err != nil || r.Events != 2 || len(ids) != 2 || ids[0] != "before" || ids[1] != "after" {
		t.Fatal(r, err, ids)
	}
}

func TestLegacyParticipantsKeepLongestGrant(t *testing.T) {
	ctx := t.Context()
	now := time.Unix(1800000000, 0)
	l := ledger.Ledger{Store: memory.New(), Now: func() time.Time { return now }}
	seedGrant(t, ctx, l, "pending", "long", "sid", "alice", "web", now)
	if ok, err := l.PublishWithRefresh(ctx, ledger.RefreshIssue{GrantID: "long", SessionRef: "sid", FamilyID: "f", AccessHash: "access", RefreshHash: "rt", TTL: 24 * time.Hour}); err != nil || !ok {
		t.Fatal(ok, err)
	}
	// Represent a participant record from v0.6.x, without a cleanup index.
	if err := l.Store.Update(ctx, func(tx ax.Tx) error {
		if err := tx.StateTx().Delete(ctx, "sp/sid"); err != nil {
			return err
		}
		return tx.StateTx().Set(ctx, "sp/sid", []byte(`{"Subject":"alice","Clients":["web"]}`))
	}); err != nil {
		t.Fatal(err)
	}
	seedGrant(t, ctx, l, "again", "short", "sid", "alice", "web", now)
	now = now.Add(2 * time.Minute)
	if _, err := l.Cleanup(ctx, 100); err != nil {
		t.Fatal(err)
	}
	if _, err := ax.Get(ctx, l.Store, "sp/sid"); err != nil {
		t.Fatal("removed before legacy grant expiry", err)
	}
	now = now.Add(24 * time.Hour)
	if _, err := l.Cleanup(ctx, 100); err != nil {
		t.Fatal(err)
	}
	if _, err := ax.Get(ctx, l.Store, "sp/sid"); !errors.Is(err, ax.ErrNotFound) {
		t.Fatal("missing backfilled deadline", err)
	}
}

func TestBackfillAbandonedParticipants(t *testing.T) {
	ctx := t.Context()
	l := ledger.Ledger{Store: memory.New()}
	if err := l.Store.Update(ctx, func(tx ax.Tx) error {
		return tx.StateTx().Set(ctx, "sp/idle", []byte(`{"Subject":"alice","Clients":["web"]}`))
	}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := l.Backfill(ctx, "sp", "idle"); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := l.Cleanup(ctx, 5); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if _, err := ax.Get(ctx, l.Store, "sp/idle"); !errors.Is(err, ax.ErrNotFound) {
		t.Fatal("abandoned participants", err)
	}
}
