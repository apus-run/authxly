package authxly_test

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/storage/memory"
)

// Use virtual time so even the exact boundary and a stalled wall clock
// are deterministic. Rotation happens 9ms after the original activation.
func TestIntrospectionClockStep(t *testing.T) {
	const step = 89 * time.Millisecond
	for _, tc := range []struct {
		name       string
		back, wait time.Duration
		active     bool
	}{
		{"normal", 0, 0, true},
		{"issued-after-activation", 3 * time.Millisecond, 3 * time.Millisecond, true},
		{"rollback", step, step, true},
		{"boundary", 100 * time.Millisecond, 100 * time.Millisecond, true},
		{"too-far", 100*time.Millisecond + 1, 0, false},
		{"frozen", step, step, false},
		{"cancel", step, time.Millisecond, false},
		{"revoke", step, step, false},
		{"expired", 0, 0, false},
		{"missing", step, 0, false},
		{"refresh", step, step, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				l := ledger.Ledger{Store: memory.New(), Issuer: "https://id.example.org"}
				seedGrant(t, ctx, l, "p", "code", "s", "alice", "app", time.Now())
				if ok, err := l.PublishWithRefresh(ctx, ledger.RefreshIssue{GrantID: "code", SessionRef: "s", FamilyID: "family", AccessHash: "at", RefreshHash: "rt", TTL: time.Hour}); err != nil || !ok {
					t.Fatalf("publish: %v", err)
				}
				time.Sleep(9 * time.Millisecond)
				if _, ok, err := l.RotateRefresh(ctx, ledger.Rotation{RefreshHash: "rt", NextRefreshHash: "next", AccessHash: "fresh", TTL: time.Hour, ClientID: "app"}); err != nil || !ok {
					t.Fatalf("rotate: %v", err)
				}
				start := time.Now()
				reader := l
				reader.Now = func() time.Time { return time.Now().Add(-tc.back) }
				id := "fresh"
				var wantErr error
				switch tc.name {
				case "frozen":
					reader.Now = func() time.Time { return start.Add(-step) }
				case "cancel":
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, tc.wait)
					defer cancel()
					wantErr = context.DeadlineExceeded
				case "revoke":
					time.AfterFunc(time.Millisecond, func() {
						if err := l.RevokeGrant(ctx, "code"); err != nil {
							t.Error(err)
						}
					})
				case "expired":
					reader.Now = func() time.Time { return start.Add(599 * time.Second) }
				case "missing":
					id = "missing"
				}
				var active bool
				var err error
				if tc.name == "refresh" {
					g, _, e := reader.InspectRefreshToken(ctx, "next")
					active, err = g.FamilyID == "family", e
				} else {
					tok, e := reader.InspectAccessToken(ctx, id)
					active, err = tok.Subject == "alice", e
				}
				if elapsed := time.Since(start); elapsed != tc.wait || active != tc.active || !errors.Is(err, wantErr) {
					t.Fatalf("elapsed=%s active=%t err=%v", elapsed, active, err)
				}
			})
		})
	}
}

// The owner check and revocation run in a write transaction after the
// read-only reuse check. The wall clock may jump between those two calls.
func TestRefreshReuseAcrossClockStep(t *testing.T) {
	for _, gap := range []time.Duration{time.Second, time.Millisecond} {
		t.Run(gap.String(), func(t *testing.T) {
			ctx := t.Context()
			now := time.Now()
			l := ledger.Ledger{Issuer: "https://id.example.org", Store: memory.New(), Now: func() time.Time { return now }}
			seedGrant(t, ctx, l, "p", "code", "s", "alice", "app", now)
			if ok, err := l.PublishWithRefresh(ctx, ledger.RefreshIssue{GrantID: "code", SessionRef: "s", FamilyID: "family", AccessHash: "at", RefreshHash: "a", TTL: time.Hour}); err != nil || !ok {
				t.Fatalf("publish: %v", err)
			}
			rotate := func(owner ax.ClientID, old, next string, want bool) {
				t.Helper()
				if _, ok, err := l.RotateRefresh(ctx, ledger.Rotation{RefreshHash: old, NextRefreshHash: next, AccessHash: "access-" + next, TTL: time.Hour, ClientID: owner}); err != nil || ok != want {
					t.Fatalf("rotate %s: ok=%v err=%v", old, ok, err)
				}
			}
			now = now.Add(gap)
			rotate("app", "a", "b", true)
			now = now.Add(time.Millisecond)
			rotate("app", "b", "c", true)
			if _, used, found, err := l.PeekRefresh(ctx, "b"); err != nil || !used || !found {
				t.Fatal("expected consumed refresh token")
			}
			after := now
			now = now.Add(-89 * time.Millisecond)
			rotate("other", "b", "d", false)
			if _, used, found, err := l.PeekRefresh(ctx, "b"); err != nil || !used || !found {
				t.Error("roll-back hid reuse or non-owner revoked grant")
			}
			rotate("app", "b", "d", false)
			rotate("app", "b", "e", false)
			now = after
			if g, _, err := l.InspectRefreshToken(ctx, "c"); err != nil || g.ID != "" {
				t.Error("successor refresh token still active", err)
			}
			if tok, err := l.InspectAccessToken(ctx, "access-c"); err != nil || tok.ID != "" {
				t.Error("successor access token still active", err)
			}
			var count int
			_, err := l.DeliverEvents(ctx, 20, func(_ context.Context, e ax.Event) error {
				if e.Kind == ax.EventRefreshReused {
					count++
				}
				return nil
			})
			if count != 1 || err != nil {
				t.Fatalf("reuse events=%d err=%v", count, err)
			}
		})
	}
}
