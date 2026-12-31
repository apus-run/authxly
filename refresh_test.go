package authxly_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/internal/protocol"
	"github.com/apus-run/authxly/storage/memory"
)

func seedGrant(t *testing.T, ctx context.Context, l ledger.Ledger, id, code, ref, sub, clientID string, now time.Time) []byte {
	t.Helper()
	registerTestClient(t, l, clientID, ax.GrantTypeAuthorizationCode, ax.GrantTypeRefreshToken)
	payload, _ := json.Marshal(ax.Access{Subject: ax.SubjectID(sub), ClientID: ax.ClientID(clientID), Audience: "api", Scopes: []string{"case.read", "offline_access"}})
	if err := l.BeginAccess(ctx, id, ref, "proof-"+id, "scope=case.read", now, ax.Access{Subject: ax.SubjectID(sub), ClientID: ax.ClientID(clientID), Audience: "api", Scopes: []string{"case.read", "offline_access"}}, "https://app.example.com/cb"); err != nil {
		t.Fatalf("BeginAccess: %v", err)
	}
	ok, err := l.Approve(ctx, code, ref, payload, id)
	if err != nil || !ok {
		t.Fatalf("Approve: ok=%v err=%v", ok, err)
	}
	return payload
}

func TestRefreshRotationAndReuseRevokesFamily(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	l := ledger.Ledger{Store: memory.New(), Issuer: "https://id.example.org", Now: func() time.Time { return now }}
	seedGrant(t, ctx, l, "p1", "code1", "sess1", "u1", "app-a", now)

	ok, err := l.PublishWithRefresh(ctx, ledger.RefreshIssue{GrantID: "code1", SessionRef: "sess1", AccessHash: "at1", FamilyID: "fam1", RefreshHash: "rt1", TTL: 24 * time.Hour})
	if err != nil || !ok {
		t.Fatalf("PublishWithRefresh: ok=%v err=%v", ok, err)
	}
	if ok, err := l.Committed(ctx, "refresh_family", "fam1"); err != nil || !ok {
		t.Fatalf("Committed(refresh_family): ok=%v err=%v", ok, err)
	}
	if ok, err := l.Committed(ctx, "refresh_token", "rt1"); err != nil || !ok {
		t.Fatalf("Committed(refresh_token): ok=%v err=%v", ok, err)
	}

	// Single-use rotation: rt1 -> rt2, at2.
	rg, rotated, err := l.RotateRefresh(ctx, ledger.Rotation{RefreshHash: "rt1", NextRefreshHash: "rt2", AccessHash: "at2", TTL: 24 * time.Hour, ClientID: "app-a"})
	if err != nil || !rotated || rg.FamilyID != "fam1" {
		t.Fatalf("RotateRefresh(rt1): rg=%+v rotated=%v err=%v", rg, rotated, err)
	}

	// Non-owning client presenting used rt1 must NOT revoke app-a's family.
	if _, rotated, err := l.RotateRefresh(ctx, ledger.Rotation{RefreshHash: "rt1", NextRefreshHash: "rtX", AccessHash: "atX", TTL: 24 * time.Hour, ClientID: "app-b"}); err != nil || rotated {
		t.Fatalf("non-owner replay must not rotate: rotated=%v err=%v", rotated, err)
	}
	if rg, _, err := l.InspectRefreshToken(ctx, "rt2"); err != nil || rg.FamilyID != "fam1" {
		t.Fatalf("rt2 must remain active after non-owner replay: rg=%+v err=%v", rg, err)
	}

	// Owning client replaying old rt1 must revoke the entire family!
	if _, reused, found, err := l.PeekRefresh(ctx, "rt1"); err != nil || !found || !reused {
		t.Fatalf("PeekRefresh(rt1) expected reused=true found=true, got reused=%v found=%v err=%v", reused, found, err)
	}
	for range 2 {
		if _, rotated, err := l.RotateRefresh(ctx, ledger.Rotation{RefreshHash: "rt1", NextRefreshHash: "rt3", AccessHash: "at3", TTL: 24 * time.Hour, ClientID: "app-a"}); err != nil || rotated {
			t.Fatalf("replay must fail rotation: rotated=%v err=%v", rotated, err)
		}
	}

	// Both current rt2 and derived access tokens at1/at2 must now be inactive.
	if rg, _, err := l.InspectRefreshToken(ctx, "rt2"); err != nil || rg.FamilyID != "" {
		t.Fatalf("rt2 must be revoked after reuse detection, got %+v", rg)
	}
	if payload, err := l.InspectAccessToken(ctx, "at2"); err != nil || payload.ID != "" {
		t.Fatalf("at2 must be revoked after family reuse detection")
	}

	// Verify EventRefreshReused was emitted in outbox.
	var reused int
	_, err = l.DeliverEvents(ctx, 20, func(_ context.Context, evt ax.Event) error {
		if evt.Kind == ax.EventRefreshReused {
			reused++
		}
		return nil
	})
	if err != nil || reused != 1 {
		t.Fatalf("reuse events=%d, err=%v", reused, err)
	}
}

func TestRefreshConcurrentRotationTriggersReuse(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	l := ledger.Ledger{Store: memory.New(), Now: func() time.Time { return now }}
	seedGrant(t, ctx, l, "p1", "code1", "sess1", "u1", "app-a", now)
	if ok, err := l.PublishWithRefresh(ctx, ledger.RefreshIssue{GrantID: "code1", SessionRef: "sess1", AccessHash: "at1", FamilyID: "fam1", RefreshHash: "rt1", TTL: time.Hour}); err != nil || !ok {
		t.Fatalf("PublishWithRefresh: ok=%v err=%v", ok, err)
	}

	var wg sync.WaitGroup
	results := make(chan bool, 2)
	for i, suffix := range []string{"a", "b"} {
		wg.Add(1)
		go func(idx int, s string) {
			defer wg.Done()
			_, ok, err := l.RotateRefresh(ctx, ledger.Rotation{RefreshHash: "rt1", NextRefreshHash: "rt-" + s, AccessHash: "at-" + s, TTL: time.Hour, ClientID: "app-a"})
			if err != nil {
				t.Errorf("goroutine %d error: %v", idx, err)
			}
			results <- ok
		}(i, suffix)
	}
	wg.Wait()
	close(results)

	successes := 0
	for ok := range results {
		if ok {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("expected exactly 1 concurrent winner before reuse revocation, got %d", successes)
	}
	// Because the losing concurrent request presented the already-used rt1, the family must be revoked.
	if rg, _, err := l.InspectRefreshToken(ctx, "rt-a"); err != nil || rg.FamilyID != "" {
		t.Fatalf("rt-a must be revoked after concurrent reuse")
	}
	if rg, _, err := l.InspectRefreshToken(ctx, "rt-b"); err != nil || rg.FamilyID != "" {
		t.Fatalf("rt-b must be revoked after concurrent reuse")
	}
}

func TestRefreshOnlineVsOfflineCentralLogout(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	l := ledger.Ledger{Store: memory.New(), Now: func() time.Time { return now }}

	// 1. Online family.
	seedGrant(t, ctx, l, "p-on", "c-on", "sess1", "u1", "app-a", now)
	if ok, err := l.PublishWithRefresh(ctx, ledger.RefreshIssue{GrantID: "c-on", SessionRef: "sess1", AccessHash: "at-on", FamilyID: "fam-on", RefreshHash: "rt-on", TTL: 24 * time.Hour}); err != nil || !ok {
		t.Fatalf("PublishWithRefresh online: ok=%v err=%v", ok, err)
	}
	// 2. Offline family NOT surviving logout.
	seedGrant(t, ctx, l, "p-off-no", "c-off-no", "sess1", "u1", "app-a", now)
	if ok, err := l.PublishWithRefresh(ctx, ledger.RefreshIssue{GrantID: "c-off-no", SessionRef: "sess1", AccessHash: "at-off-no", FamilyID: "fam-off-no", RefreshHash: "rt-off-no", TTL: 24 * time.Hour, Offline: true}); err != nil || !ok {
		t.Fatalf("PublishWithRefresh offline(no): ok=%v err=%v", ok, err)
	}
	// 3. Offline family surviving logout.
	seedGrant(t, ctx, l, "p-off-yes", "c-off-yes", "sess1", "u1", "app-a", now)
	if ok, err := l.PublishWithRefresh(ctx, ledger.RefreshIssue{GrantID: "c-off-yes", SessionRef: "sess1", AccessHash: "at-off-yes", FamilyID: "fam-off-yes", RefreshHash: "rt-off-yes", TTL: 24 * time.Hour, Offline: true, OfflineSurvivesLogout: true}); err != nil || !ok {
		t.Fatalf("PublishWithRefresh offline(yes): ok=%v err=%v", ok, err)
	}

	// Central logout terminates sess1.
	if err := l.RevokeSession(ctx, "sess1"); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}

	// Online and offline(no) must both be rejected.
	if rg, _, err := l.InspectRefreshToken(ctx, "rt-on"); err != nil || rg.FamilyID != "" {
		t.Fatalf("online refresh token must fail after central logout")
	}
	if rg, _, err := l.InspectRefreshToken(ctx, "rt-off-no"); err != nil || rg.FamilyID != "" {
		t.Fatalf("offline refresh token with OfflineSurvivesLogout=false must fail after central logout")
	}

	// Offline(yes) survives central logout and can rotate.
	rg, _, err := l.InspectRefreshToken(ctx, "rt-off-yes")
	if err != nil || rg.FamilyID != "fam-off-yes" || !rg.OfflineSurvivesLogout {
		t.Fatalf("offline(yes) refresh token must survive central logout: rg=%+v err=%v", rg, err)
	}
	survives, err := l.InspectAccessToken(ctx, "at-off-yes")
	if err != nil || !survives.OfflineSurvivesLogout {
		t.Fatalf("offline(yes) access token must report offlineSurvives=true, err=%v", err)
	}
	if _, rotated, err := l.RotateRefresh(ctx, ledger.Rotation{RefreshHash: "rt-off-yes", NextRefreshHash: "rt-off-yes-2", AccessHash: "at-off-yes-2", TTL: 24 * time.Hour, ClientID: "app-a"}); err != nil || !rotated {
		t.Fatalf("offline(yes) rotation must succeed after central logout: rotated=%v err=%v", rotated, err)
	}

	// Dependencies.BoundRefresh skips dead session for offlineSurvivesLogout, while still enforcing Policy.
	deps := protocol.Host{
		Browser: protocol.Browser{
			Status: ax.StatusFunc(func(context.Context, ax.SessionRef, ax.SubjectID) (bool, error) { return false, nil }),
			Policy: ax.PolicyFunc(func(context.Context, ax.Access) (bool, error) { return true, nil }),
		},
		Tokens: ax.Tokens{Refresh: &ax.RefreshConfig{OfflineSurvivesLogout: true}},
	}
	acc := ax.Access{Subject: "u1", ClientID: "app-a", Audience: "api", Scopes: []string{"case.read"}}
	if err := deps.BoundRefresh(ctx, "sess1", acc, false); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("online BoundRefresh with dead session must fail: %v", err)
	}
	if err := deps.BoundRefresh(ctx, "sess1", acc, true); err != nil {
		t.Fatalf("offline BoundRefresh with surviving config should pass: %v", err)
	}
	deps.Browser.Policy = ax.PolicyFunc(func(context.Context, ax.Access) (bool, error) { return false, nil })
	if err := deps.BoundRefresh(ctx, "sess1", acc, true); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("offline BoundRefresh must still enforce Policy: %v", err)
	}

	// Disabling subject still immediately invalidates offline(yes).
	if err := l.SetSubjectEnabled(ctx, "u1", false); err != nil {
		t.Fatalf("SetSubjectEnabled: %v", err)
	}
	if rg, _, err := l.InspectRefreshToken(ctx, "rt-off-yes-2"); err != nil || rg.FamilyID != "" {
		t.Fatalf("disabling subject must invalidate offline refresh token")
	}
}

func TestRefreshRevocationAndExpiryCleanup(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	l := ledger.Ledger{Store: memory.New(), Now: func() time.Time { return now }}
	seedGrant(t, ctx, l, "p1", "c1", "sess1", "u1", "app-a", now)
	if ok, err := l.PublishWithRefresh(ctx, ledger.RefreshIssue{GrantID: "c1", SessionRef: "sess1", AccessHash: "at1", FamilyID: "fam1", RefreshHash: "rt1", TTL: 30 * time.Minute}); err != nil || !ok {
		t.Fatalf("PublishWithRefresh: ok=%v err=%v", ok, err)
	}

	// Revoking single access token preserves refresh family.
	if err := l.RevokeToken(ctx, "at1", func(ax.Grant) bool { return true }); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	if payload, err := l.InspectAccessToken(ctx, "at1"); err != nil || payload.ID != "" {
		t.Fatalf("at1 should be revoked")
	}
	if rg, _, err := l.InspectRefreshToken(ctx, "rt1"); err != nil || rg.FamilyID != "fam1" {
		t.Fatalf("rt1 must remain active after single access token revoke")
	}

	// Rotate to get at2 & rt2, then revoke refresh token -> revokes entire family including at2.
	if _, rotated, err := l.RotateRefresh(ctx, ledger.Rotation{RefreshHash: "rt1", NextRefreshHash: "rt2", AccessHash: "at2", TTL: 30 * time.Minute, ClientID: "app-a"}); err != nil || !rotated {
		t.Fatalf("RotateRefresh: rotated=%v err=%v", rotated, err)
	}
	if err := l.RevokeRefreshToken(ctx, "rt2", func(ax.Grant) bool { return true }); err != nil {
		t.Fatalf("RevokeRefreshToken: %v", err)
	}
	if rg, _, err := l.InspectRefreshToken(ctx, "rt2"); err != nil || rg.FamilyID != "" {
		t.Fatalf("rt2 must be inactive after family revoke")
	}
	if payload, err := l.InspectAccessToken(ctx, "at2"); err != nil || payload.ID != "" {
		t.Fatalf("at2 must be inactive after refresh family revoke")
	}

	// Advance clock to exact expiry boundary and verify Cleanup drains rt and rf.
	now = now.Add(30 * time.Minute)
	removed, err := l.Cleanup(ctx, 100)
	if err != nil || removed < 2 {
		t.Fatalf("Cleanup expected >=2 removed, got %d err=%v", removed, err)
	}
	if ok, err := l.Committed(ctx, "refresh_family", "fam1"); err != nil || ok {
		t.Fatalf("fam1 should be cleaned up, ok=%v err=%v", ok, err)
	}
}

func TestRefreshGrantLifetime(t *testing.T) {
	for _, mode := range []string{"revoke", "revoke-after-cleanup", "reuse", "reuse-with-refresh"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			start := time.Unix(1700000000, 0)
			now := start
			l := ledger.Ledger{Store: memory.New(), Now: func() time.Time { return now }}
			seedGrant(t, ctx, l, "pending", "code", "sid", "alice", "app", now)
			if ok, err := l.PublishWithRefresh(ctx, ledger.RefreshIssue{GrantID: "code", SessionRef: "sid", AccessHash: "access", FamilyID: "family", RefreshHash: "refresh", TTL: time.Hour, Offline: true, OfflineSurvivesLogout: true}); err != nil || !ok {
				t.Fatalf("publish: %v %v", ok, err)
			}
			full := []string{"case.read", "offline_access"}
			if _, ok, err := l.RotateRefresh(ctx, ledger.Rotation{RefreshHash: "refresh", NextRefreshHash: "next", AccessHash: "limited", TTL: time.Hour, ClientID: "app", Scopes: []string{"case.read"}}); err != nil || !ok {
				t.Fatal(err)
			}
			for key, want := range map[string][]string{"access": full, "limited": {"case.read"}} {
				if token, err := l.InspectAccessToken(ctx, key); err != nil || !slices.Equal(token.Scopes, want) || !slices.Equal(token.Access().Scopes, want) || !slices.Equal(token.Grant.Scopes, full) {
					t.Fatal("wrong scope", token, err)
				}
			}
			if rg, _, err := l.InspectRefreshToken(ctx, "next"); err != nil || !slices.Equal(rg.Scopes, full) {
				t.Fatal("rotation changed family grant")
			}
			switch mode {
			case "revoke":
				if err := l.RevokeGrant(ctx, "code"); err != nil {
					t.Fatal(err)
				}
			case "reuse":
				if ok, err := l.Publish(ctx, "code", "sid", "unused"); err != nil || ok {
					t.Fatalf("reuse: %v %v", ok, err)
				}
			case "reuse-with-refresh":
				if ok, err := l.PublishWithRefresh(ctx, ledger.RefreshIssue{GrantID: "code", SessionRef: "sid", AccessHash: "unused", FamilyID: "other", RefreshHash: "never", TTL: time.Hour}); err != nil || ok {
					t.Fatalf("reuse: %v %v", ok, err)
				}
			case "revoke-after-cleanup":
				now = start.Add(10 * time.Minute)
				if _, ok, err := l.RotateRefresh(ctx, ledger.Rotation{RefreshHash: "next", NextRefreshHash: "later", AccessHash: "fresh", TTL: time.Hour, ClientID: "app"}); err != nil || !ok {
					t.Fatalf("late rotation: %v %v", ok, err)
				}
			}
			now = start.Add(12 * time.Minute)
			if _, err := l.Cleanup(ctx, 100); err != nil {
				t.Fatal(err)
			}
			if exists, err := l.Committed(ctx, "code", "code"); err != nil || exists {
				t.Fatal("code snapshot not collected")
			}
			if exists, err := l.Committed(ctx, "grant", "code"); err != nil || !exists {
				t.Fatal("live grant collected before absolute expiry")
			}
			current := "next"
			if mode == "revoke-after-cleanup" {
				current = "later"
				if b, err := l.InspectAccessToken(ctx, "fresh"); err != nil || !slices.Equal(b.Scopes, full) {
					t.Fatal("cleanup invalidated a live family")
				}
				if err := l.RevokeGrant(ctx, "code"); err != nil {
					t.Fatal(err)
				}
				if b, err := l.InspectAccessToken(ctx, "fresh"); err != nil || b.ID != "" {
					t.Fatal("derived token survived revocation")
				}
			}
			if _, _, found, err := l.PeekRefresh(ctx, current); err != nil || found {
				t.Fatal("revoked refresh available")
			}
			if rg, _, err := l.InspectRefreshToken(ctx, current); err != nil || rg.FamilyID != "" {
				t.Fatal("revoked family active")
			}
			if _, ok, err := l.RotateRefresh(ctx, ledger.Rotation{RefreshHash: current, NextRefreshHash: "again", AccessHash: "unused", TTL: time.Hour, ClientID: "app"}); err != nil || ok {
				t.Fatalf("revoked rotation: %v %v", ok, err)
			}
			now = start.Add(time.Hour)
			if _, err := l.Cleanup(ctx, 100); err != nil {
				t.Fatal(err)
			}
			if ok, err := l.Committed(ctx, "refresh_family", "family"); err != nil || ok {
				t.Fatal("family link not collected")
			}
		})
	}
}

func TestExpiredRefreshHasNoEffectBeforeCleanup(t *testing.T) {
	ctx := t.Context()
	now := time.Unix(1700000000, 0)
	l := ledger.Ledger{Store: memory.New(), Issuer: "https://op.example", Now: func() time.Time { return now }}
	seedGrant(t, ctx, l, "pending", "code", "sid", "alice", "web", now)
	if ok, err := l.PublishWithRefresh(ctx, ledger.RefreshIssue{GrantID: "code", SessionRef: "sid", AccessHash: "access", FamilyID: "family", RefreshHash: "first", TTL: time.Hour}); err != nil || !ok {
		t.Fatal("publish", err)
	}

	rotate := func(old, next string, ttl time.Duration) {
		t.Helper()
		if _, ok, err := l.RotateRefresh(ctx, ledger.Rotation{RefreshHash: old, NextRefreshHash: next, AccessHash: "at-" + next, TTL: ttl, ClientID: "web"}); err != nil || !ok {
			t.Fatal("rotate", err)
		}
	}
	rotate("first", "short", time.Minute)
	rotate("short", "current", time.Hour)
	now = now.Add(time.Minute)
	if _, _, found, err := l.PeekRefresh(ctx, "short"); err != nil || found {
		t.Error("expired credential returned by PeekRefresh", err)
	}
	if err := l.RevokeRefreshToken(ctx, "short", func(g ax.Grant) bool { return g.ClientID == "web" }); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := l.RotateRefresh(ctx, ledger.Rotation{RefreshHash: "short", NextRefreshHash: "unused", AccessHash: "unused", TTL: time.Hour, ClientID: "web"}); err != nil || ok {
		t.Fatal("expired rotation", err)
	}
	if rg, _, err := l.InspectRefreshToken(ctx, "current"); err != nil || rg.FamilyID != "family" {
		t.Fatal("expired credential affected live successor", err)
	}
}

func TestRefreshUnknownCommit(t *testing.T) {
	ctx := t.Context()
	l := ledger.Ledger{Store: memory.New()}
	seedGrant(t, ctx, l, "pending", "code", "sid", "alice", "app", time.Now())
	if ok, err := l.PublishWithRefresh(ctx, ledger.RefreshIssue{GrantID: "code", SessionRef: "sid", AccessHash: "access", FamilyID: "family", RefreshHash: "old", TTL: time.Hour}); err != nil || !ok {
		t.Fatal("publish", err)
	}
	driver := l
	driver.Store = &commitFailStore{Store: l.Store, commitOK: true, commitErr: ax.ErrDenied}
	grant, ok, err := driver.RotateRefresh(ctx, ledger.Rotation{RefreshHash: "old", NextRefreshHash: "next", AccessHash: "fresh", TTL: time.Hour, ClientID: "app"})
	if ok || !errors.Is(err, ax.ErrCommitUnknown) || grant.FamilyID != "" || grant.Scopes != nil {
		t.Fatal("unknown rotation exposed a grant", err)
	}
	if err := driver.RevokeGrant(ctx, "code"); !errors.Is(err, ax.ErrCommitUnknown) {
		t.Fatal("unknown revocation", err)
	}
	if data, err := l.InspectAccessToken(ctx, "fresh"); err != nil || data.ID != "" {
		t.Fatal("committed revocation not visible", err)
	}
}
