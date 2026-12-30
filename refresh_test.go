package authxly_test

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/memory"
)

func seedGrant(t *testing.T, ctx context.Context, l ax.Ledger, id, code, ref, sub, clientID string, now time.Time) []byte {
	t.Helper()
	payload, _ := json.Marshal(ax.Access{Subject: sub, ClientID: clientID, Audience: "api", Scopes: []string{"case.read", "offline_access"}})
	if err := l.BeginAccess(ctx, id, ref, "proof-"+id, "scope=case.read", now, ax.Access{Subject: sub, ClientID: clientID, Audience: "api", Scopes: []string{"case.read"}}, "https://app.example.com/cb"); err != nil {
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
	l := ax.Ledger{Store: memory.New(), Issuer: "https://id.example.org", Now: func() time.Time { return now }}
	seedGrant(t, ctx, l, "p1", "code1", "sess1", "u1", "app-a", now)

	ok, err := l.PublishWithRefresh(ctx, "code1", "sess1", "at1", "fam1", "rt1", false, false, 24*time.Hour)
	if err != nil || !ok {
		t.Fatalf("PublishWithRefresh: ok=%v err=%v", ok, err)
	}
	if ok, err := l.Committed(ctx, "refresh_family", "fam1"); err != nil || !ok {
		t.Fatalf("Committed(refresh_family): ok=%v err=%v", ok, err)
	}
	if ok, err := l.Committed(ctx, "refresh_token", "rt1"); err != nil || !ok {
		t.Fatalf("Committed(refresh_token): ok=%v err=%v", ok, err)
	}

	ownsA := func(b []byte) bool {
		var a ax.Access
		return json.Unmarshal(b, &a) == nil && a.ClientID == "app-a"
	}
	ownsB := func(b []byte) bool {
		var a ax.Access
		return json.Unmarshal(b, &a) == nil && a.ClientID == "app-b"
	}

	// Single-use rotation: rt1 -> rt2, at2.
	rg, rotated, err := l.RotateRefresh(ctx, "rt1", "rt2", "at2", 24*time.Hour, ownsA)
	if err != nil || !rotated || rg.FamilyID != "fam1" {
		t.Fatalf("RotateRefresh(rt1): rg=%+v rotated=%v err=%v", rg, rotated, err)
	}

	// Non-owning client presenting used rt1 must NOT revoke app-a's family.
	if _, rotated, err := l.RotateRefresh(ctx, "rt1", "rtX", "atX", 24*time.Hour, ownsB); err != nil || rotated {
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
		if _, rotated, err := l.RotateRefresh(ctx, "rt1", "rt3", "at3", 24*time.Hour, ownsA); err != nil || rotated {
			t.Fatalf("replay must fail rotation: rotated=%v err=%v", rotated, err)
		}
	}

	// Both current rt2 and derived access tokens at1/at2 must now be inactive.
	if rg, _, err := l.InspectRefreshToken(ctx, "rt2"); err != nil || rg.FamilyID != "" {
		t.Fatalf("rt2 must be revoked after reuse detection, got %+v", rg)
	}
	if _, payload, _, _, err := l.InspectAccessToken(ctx, "at2"); err != nil || payload != nil {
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
	l := ax.Ledger{Store: memory.New(), Now: func() time.Time { return now }}
	seedGrant(t, ctx, l, "p1", "code1", "sess1", "u1", "app-a", now)
	if ok, err := l.PublishWithRefresh(ctx, "code1", "sess1", "at1", "fam1", "rt1", false, false, time.Hour); err != nil || !ok {
		t.Fatalf("PublishWithRefresh: ok=%v err=%v", ok, err)
	}
	owns := func([]byte) bool { return true }

	var wg sync.WaitGroup
	results := make(chan bool, 2)
	for i, suffix := range []string{"a", "b"} {
		wg.Add(1)
		go func(idx int, s string) {
			defer wg.Done()
			_, ok, err := l.RotateRefresh(ctx, "rt1", "rt-"+s, "at-"+s, time.Hour, owns)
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
	l := ax.Ledger{Store: memory.New(), Now: func() time.Time { return now }}

	// 1. Online family.
	seedGrant(t, ctx, l, "p-on", "c-on", "sess1", "u1", "app-a", now)
	if ok, err := l.PublishWithRefresh(ctx, "c-on", "sess1", "at-on", "fam-on", "rt-on", false, false, 24*time.Hour); err != nil || !ok {
		t.Fatalf("PublishWithRefresh online: ok=%v err=%v", ok, err)
	}
	// 2. Offline family NOT surviving logout.
	seedGrant(t, ctx, l, "p-off-no", "c-off-no", "sess1", "u1", "app-a", now)
	if ok, err := l.PublishWithRefresh(ctx, "c-off-no", "sess1", "at-off-no", "fam-off-no", "rt-off-no", true, false, 24*time.Hour); err != nil || !ok {
		t.Fatalf("PublishWithRefresh offline(no): ok=%v err=%v", ok, err)
	}
	// 3. Offline family surviving logout.
	seedGrant(t, ctx, l, "p-off-yes", "c-off-yes", "sess1", "u1", "app-a", now)
	if ok, err := l.PublishWithRefresh(ctx, "c-off-yes", "sess1", "at-off-yes", "fam-off-yes", "rt-off-yes", true, true, 24*time.Hour); err != nil || !ok {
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
	_, _, _, survives, err := l.InspectAccessToken(ctx, "at-off-yes")
	if err != nil || !survives {
		t.Fatalf("offline(yes) access token must report offlineSurvives=true, err=%v", err)
	}
	if _, rotated, err := l.RotateRefresh(ctx, "rt-off-yes", "rt-off-yes-2", "at-off-yes-2", 24*time.Hour, func([]byte) bool { return true }); err != nil || !rotated {
		t.Fatalf("offline(yes) rotation must succeed after central logout: rotated=%v err=%v", rotated, err)
	}

	// Dependencies.BoundRefresh skips dead session for offlineSurvivesLogout, while still enforcing Policy.
	deps := ax.Dependencies{
		Status:  ax.StatusFunc(func(context.Context, string, string) (bool, error) { return false, nil }),
		Policy:  ax.PolicyFunc(func(context.Context, ax.Access) (bool, error) { return true, nil }),
		Refresh: &ax.RefreshConfig{OfflineSurvivesLogout: true},
	}
	acc := ax.Access{Subject: "u1", ClientID: "app-a", Audience: "api", Scopes: []string{"case.read"}}
	if err := deps.BoundRefresh(ctx, "sess1", acc, false); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("online BoundRefresh with dead session must fail: %v", err)
	}
	if err := deps.BoundRefresh(ctx, "sess1", acc, true); err != nil {
		t.Fatalf("offline BoundRefresh with surviving config should pass: %v", err)
	}
	deps.Policy = ax.PolicyFunc(func(context.Context, ax.Access) (bool, error) { return false, nil })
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
	l := ax.Ledger{Store: memory.New(), Now: func() time.Time { return now }}
	seedGrant(t, ctx, l, "p1", "c1", "sess1", "u1", "app-a", now)
	if ok, err := l.PublishWithRefresh(ctx, "c1", "sess1", "at1", "fam1", "rt1", false, false, 30*time.Minute); err != nil || !ok {
		t.Fatalf("PublishWithRefresh: ok=%v err=%v", ok, err)
	}

	// Revoking single access token preserves refresh family.
	if err := l.RevokeToken(ctx, "at1", func([]byte) bool { return true }); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	if _, payload, _, _, err := l.InspectAccessToken(ctx, "at1"); err != nil || payload != nil {
		t.Fatalf("at1 should be revoked")
	}
	if rg, _, err := l.InspectRefreshToken(ctx, "rt1"); err != nil || rg.FamilyID != "fam1" {
		t.Fatalf("rt1 must remain active after single access token revoke")
	}

	// Rotate to get at2 & rt2, then revoke refresh token -> revokes entire family including at2.
	if _, rotated, err := l.RotateRefresh(ctx, "rt1", "rt2", "at2", 30*time.Minute, func([]byte) bool { return true }); err != nil || !rotated {
		t.Fatalf("RotateRefresh: rotated=%v err=%v", rotated, err)
	}
	if err := l.RevokeRefreshToken(ctx, "rt2", func([]byte) bool { return true }); err != nil {
		t.Fatalf("RevokeRefreshToken: %v", err)
	}
	if rg, _, err := l.InspectRefreshToken(ctx, "rt2"); err != nil || rg.FamilyID != "" {
		t.Fatalf("rt2 must be inactive after family revoke")
	}
	if _, payload, _, _, err := l.InspectAccessToken(ctx, "at2"); err != nil || payload != nil {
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
	for _, mode := range []string{"revoke", "revoke-after-cleanup", "reuse", "reuse-with-refresh", "legacy"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			start := time.Unix(1700000000, 0)
			now := start
			l := ax.Ledger{Store: memory.New(), Now: func() time.Time { return now }}
			full := seedGrant(t, ctx, l, "pending", "code", "sid", "alice", "app", now)
			if ok, err := l.PublishWithRefresh(ctx, "code", "sid", "access", "family", "refresh", true, true, time.Hour); err != nil || !ok {
				t.Fatalf("publish: %v %v", ok, err)
			}
			owns := func(b []byte) bool { return string(b) == string(full) }
			if _, ok, err := l.RotateRefreshWithPayload(ctx, "refresh", "next", "limited", time.Hour, owns, []byte("read")); err != nil || !ok {
				t.Fatalf("rotate: %v %v", ok, err)
			}
			for key, want := range map[string]string{"access": string(full), "limited": "read"} {
				if _, b, err := l.Token(ctx, key); err != nil || string(b) != want {
					t.Fatalf("payload for %s: %v", key, err)
				}
			}
			if rg, _, err := l.InspectRefreshToken(ctx, "next"); err != nil || !owns(rg.Payload) {
				t.Fatal("rotation changed family grant")
			}
			switch mode {
			case "legacy", "revoke":
				if mode == "legacy" {
					if err := l.Store.Delete(ctx, "gf/code"); err != nil {
						t.Fatal(err)
					}
				}
				if err := l.RevokeGrant(ctx, "code"); err != nil {
					t.Fatal(err)
				}
			case "reuse":
				if ok, err := l.Publish(ctx, "code", "sid", "unused"); err != nil || ok {
					t.Fatalf("reuse: %v %v", ok, err)
				}
			case "reuse-with-refresh":
				if ok, err := l.PublishWithRefresh(ctx, "code", "sid", "unused", "other", "never", false, false, time.Hour); err != nil || ok {
					t.Fatalf("reuse: %v %v", ok, err)
				}
			case "revoke-after-cleanup":
				now = start.Add(10 * time.Minute)
				if _, ok, err := l.RotateRefresh(ctx, "next", "later", "fresh", time.Hour, owns); err != nil || !ok {
					t.Fatalf("late rotation: %v %v", ok, err)
				}
			}
			now = start.Add(12 * time.Minute)
			if _, err := l.Cleanup(ctx, 100); err != nil {
				t.Fatal(err)
			}
			if exists, err := l.Committed(ctx, "grant", "code"); err != nil || exists {
				t.Fatal("original grant not collected")
			}
			current := "next"
			if mode == "revoke-after-cleanup" {
				current = "later"
				if _, b, err := l.Token(ctx, "fresh"); err != nil || !owns(b) {
					t.Fatal("cleanup invalidated a live family")
				}
				if err := l.RevokeGrant(ctx, "code"); err != nil {
					t.Fatal(err)
				}
				if _, b, err := l.Token(ctx, "fresh"); err != nil || b != nil {
					t.Fatal("derived token survived revocation")
				}
			}
			if _, _, found, err := l.PeekRefresh(ctx, current); err != nil || found {
				t.Fatal("revoked refresh available")
			}
			if rg, _, err := l.InspectRefreshToken(ctx, current); err != nil || rg.FamilyID != "" {
				t.Fatal("revoked family active")
			}
			if _, ok, err := l.RotateRefresh(ctx, current, "again", "unused", time.Hour, owns); err != nil || ok {
				t.Fatalf("revoked rotation: %v %v", ok, err)
			}
			now = start.Add(time.Hour)
			if _, err := l.Cleanup(ctx, 100); err != nil {
				t.Fatal(err)
			}
			if _, err := l.Store.Get(ctx, "gf/code"); !errors.Is(err, ax.ErrNotFound) {
				t.Fatal("family link not collected")
			}
		})
	}
}

func TestExpiredRefreshHasNoEffectBeforeCleanup(t *testing.T) {
	ctx := t.Context()
	now := time.Unix(1700000000, 0)
	l := ax.Ledger{Store: memory.New(), Issuer: "https://op.example", Now: func() time.Time { return now }}
	seedGrant(t, ctx, l, "pending", "code", "sid", "alice", "web", now)
	if ok, err := l.PublishWithRefresh(ctx, "code", "sid", "access", "family", "first", false, false, time.Hour); err != nil || !ok {
		t.Fatal("publish", err)
	}
	owns := func([]byte) bool { return true }
	rotate := func(old, next string, ttl time.Duration) {
		t.Helper()
		if _, ok, err := l.RotateRefresh(ctx, old, next, "at-"+next, ttl, owns); err != nil || !ok {
			t.Fatal("rotate", err)
		}
	}
	rotate("first", "short", time.Minute)
	rotate("short", "current", time.Hour)
	now = now.Add(time.Minute)
	if _, _, found, err := l.PeekRefresh(ctx, "short"); err != nil || found {
		t.Error("expired credential returned by PeekRefresh", err)
	}
	if err := l.RevokeRefreshToken(ctx, "short", owns); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := l.RotateRefresh(ctx, "short", "unused", "unused", time.Hour, owns); err != nil || ok {
		t.Fatal("expired rotation", err)
	}
	if rg, _, err := l.InspectRefreshToken(ctx, "current"); err != nil || rg.FamilyID != "family" {
		t.Fatal("expired credential affected live successor", err)
	}
}

func TestRefreshUnknownCommit(t *testing.T) {
	ctx := t.Context()
	l := ax.Ledger{Store: memory.New()}
	seedGrant(t, ctx, l, "pending", "code", "sid", "alice", "app", time.Now())
	if ok, err := l.PublishWithRefresh(ctx, "code", "sid", "access", "family", "old", false, false, time.Hour); err != nil || !ok {
		t.Fatal("publish", err)
	}
	driver := l
	driver.Store = &commitFailStore{Store: l.Store, commitOK: true, commitErr: ax.ErrDenied}
	grant, ok, err := driver.RotateRefresh(ctx, "old", "next", "fresh", time.Hour, func([]byte) bool { return true })
	if ok || !errors.Is(err, ax.ErrCommitUnknown) || grant.FamilyID != "" || grant.Payload != nil {
		t.Fatal("unknown rotation exposed a grant", err)
	}
	if err := driver.RevokeGrant(ctx, "code"); !errors.Is(err, ax.ErrCommitUnknown) {
		t.Fatal("unknown revocation", err)
	}
	if _, data, err := l.Token(ctx, "fresh"); err != nil || data != nil {
		t.Fatal("committed revocation not visible", err)
	}
}
