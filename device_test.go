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

func TestDeviceUserCodeGenerationAndNormalization(t *testing.T) {
	seen := make(map[string]bool, 32)
	for i := 0; i < 32; i++ {
		code, err := ax.GenerateUserCode()
		if err != nil {
			t.Fatalf("GenerateUserCode: %v", err)
		}
		if len(code) != 9 || code[4] != '-' {
			t.Fatalf("unexpected format %q", code)
		}
		if seen[code] {
			t.Fatalf("duplicate generated code %q", code)
		}
		seen[code] = true
		norm := ax.NormalizeUserCode(" " + code[:4] + " " + code[5:] + " ")
		if len(norm) != 8 {
			t.Fatalf("NormalizeUserCode(%q) = %q", code, norm)
		}
	}
	// Ambiguous vowels/digits and wrong lengths must be rejected.
	for _, bad := range []string{"", "ABCD-EFGH", "0123-4567", "BCDF-GHJ", "BCDF-GHJK-L"} {
		if got := ax.NormalizeUserCode(bad); got != "" {
			t.Errorf("NormalizeUserCode(%q) = %q, want empty", bad, got)
		}
	}
}

func TestDeviceAuthorizationLifecycleSlowDownAndRevocation(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	store := memory.New()
	book := ledger.Ledger{Store: store, Issuer: "https://id.example.org", Now: func() time.Time { return now }}

	userCode, err := ax.GenerateUserCode()
	if err != nil {
		t.Fatal(err)
	}
	client := registerTestClient(t, book, "cli-app", ax.GrantTypeDeviceCode)
	if err := book.BeginDevice(ctx, "dev-hash-1", userCode, client, "api", []string{"read"}, 5*time.Minute, 5*time.Second); err != nil {
		t.Fatalf("BeginDevice: %v", err)
	}

	// Lookup by lowercase/unhyphenated user code works.
	st, found, err := book.LookupDeviceByUserCode(ctx, userCode[:4]+userCode[5:])
	if err != nil || !found || st.ClientID != "cli-app" || st.Status != ax.DevicePending {
		t.Fatalf("LookupDeviceByUserCode = (%+v, %v, %v)", st, found, err)
	}

	// Wrong client cannot poll or observe another client's device flow.
	res, err := book.PollDevice(ctx, "dev-hash-1", "other-client", "tok-wrong", 10*time.Minute)
	if err != nil || res.Status != ax.DeviceExpired {
		t.Fatalf("wrong client poll = (%+v, %v), want expired_token", res, err)
	}

	// First poll is authorization_pending.
	res, err = book.PollDevice(ctx, "dev-hash-1", "cli-app", "tok-1", 10*time.Minute)
	if err != nil || res.Status != ax.DevicePending {
		t.Fatalf("first poll = (%+v, %v), want authorization_pending", res, err)
	}

	// Polling again after only 2s triggers RFC 8628 slow_down and bumps interval to 10s.
	now = now.Add(2 * time.Second)
	res, err = book.PollDevice(ctx, "dev-hash-1", "cli-app", "tok-1", 10*time.Minute)
	if err != nil || res.Status != ax.DeviceSlowDown || res.Interval != 10*time.Second {
		t.Fatalf("fast poll = (%+v, %v), want slow_down with 10s interval", res, err)
	}

	// Waiting full 10s returns authorization_pending again.
	now = now.Add(10 * time.Second)
	res, err = book.PollDevice(ctx, "dev-hash-1", "cli-app", "tok-1", 10*time.Minute)
	if err != nil || res.Status != ax.DevicePending {
		t.Fatalf("paced poll = (%+v, %v), want authorization_pending", res, err)
	}

	// User approves the device code on the verification page.
	ok, err := deviceDecision(ctx, book, userCode, "sess-1")
	if err != nil || !ok {
		t.Fatalf("ApproveDevice = (%v, %v), want (true, nil)", ok, err)
	}

	// Single-use user_code is consumed immediately upon approval.
	if _, found, err := book.LookupDeviceByUserCode(ctx, userCode); err != nil || found {
		t.Fatalf("expected user_code consumed after approval, got found=%v err=%v", found, err)
	}

	// Next poll redeems once and issues a standard Ledger token binding.
	res, err = book.PollDevice(ctx, "dev-hash-1", "cli-app", "tok-1", 10*time.Minute)
	if err != nil || res.Status != ax.DeviceApproved || res.Grant.Subject != "alice" || res.Grant.GrantType != ax.GrantTypeDeviceCode {
		t.Fatalf("approved poll = (%+v, %v)", res, err)
	}

	// Re-polling the redeemed device_code fails (one-time redemption).
	res2, err := book.PollDevice(ctx, "dev-hash-1", "cli-app", "tok-2", 10*time.Minute)
	if err != nil || res2.Status != ax.DeviceExpired {
		t.Fatalf("re-poll after redemption = (%+v, %v), want expired_token", res2, err)
	}

	// Issued access token is inspectable via standard Ledger.Token and revoked by RevokeSession.
	token, err := book.InspectAccessToken(ctx, "tok-1")
	if err != nil || token.SessionRef != "sess-1" || token.Subject != "alice" {
		t.Fatal("wrong device token", token, err)
	}
	if err := book.RevokeSession(ctx, "sess-1"); err != nil {
		t.Fatal(err)
	}
	if token, err := book.InspectAccessToken(ctx, "tok-1"); err != nil || token.ID != "" {
		t.Fatal("token should be revoked", err)
	}
}

func TestDeviceDenyAndA26ExpiryBoundary(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	book := ledger.Ledger{Store: memory.New(), Issuer: "https://id.example.org", Now: func() time.Time { return now }}

	// Deny flow.
	code1, _ := ax.GenerateUserCode()
	client := registerTestClient(t, book, "cli", ax.GrantTypeDeviceCode)
	if err := book.BeginDevice(ctx, "dev-deny", code1, client, "api", []string{"read"}, 5*time.Minute, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	ok, err := deviceDecision(ctx, book, code1, "")
	if err != nil || !ok {
		t.Fatalf("DenyDevice = (%v, %v)", ok, err)
	}
	res, err := book.PollDevice(ctx, "dev-deny", "cli", "tok-x", 10*time.Minute)
	if err != nil || res.Status != ax.DeviceAccessDenied {
		t.Fatalf("denied poll = (%+v, %v), want access_denied", res, err)
	}

	// A26 exact expiry boundary: now == ExpiresAt must expire immediately.
	code2, _ := ax.GenerateUserCode()
	if err := book.BeginDevice(ctx, "dev-exp", code2, client, "api", []string{"read"}, 5*time.Minute, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	now = now.Add(5 * time.Minute)
	if _, found, err := book.LookupDeviceByUserCode(ctx, code2); err != nil || found {
		t.Fatalf("LookupDeviceByUserCode at exact expiry = (%v, %v), want false", found, err)
	}
	res, err = book.PollDevice(ctx, "dev-exp", "cli", "tok-y", 10*time.Minute)
	if err != nil || res.Status != ax.DeviceExpired {
		t.Fatalf("poll at exact expiry = (%+v, %v), want expired_token", res, err)
	}
	if removed, err := book.Cleanup(ctx, 10); err != nil || removed < 0 {
		t.Fatalf("Cleanup = (%d, %v)", removed, err)
	}
}

func TestCheckedDeviceRedemption(t *testing.T) {
	ctx := t.Context()
	l := ledger.Ledger{Store: memory.New()}
	code, err := ax.GenerateUserCode()
	if err != nil {
		t.Fatal(err)
	}
	client := registerTestClient(t, l, "tv", ax.GrantTypeDeviceCode)
	if err = l.BeginDevice(ctx, "device", code, client, "api", []string{"read"}, time.Minute, time.Second); err != nil {
		t.Fatal(err)
	}
	if ok, err := deviceDecision(ctx, l, code, "session"); err != nil || !ok {
		t.Fatalf("approve: %v %v", ok, err)
	}
	check := func(status ax.DeviceStatus, g ax.Grant) error {
		ref, a := g.SessionRef, g.Access()
		if status != ax.DeviceApproved || ref != "session" || a.Subject != "alice" || a.ClientID != "tv" || a.Audience != "api" || len(a.Scopes) != 1 || a.Scopes[0] != "read" || g.ID != "device" {
			t.Fatal("wrong approval")
		}
		return ax.ErrDenied
	}
	if _, err = l.PollDeviceChecked(ctx, "device", "tv", "first", time.Minute, check); err != ax.ErrDenied {
		t.Fatalf("check: %v", err)
	}
	if ok, err := l.Committed(ctx, "token", "first"); err != nil || ok {
		t.Fatal("token committed before approval check")
	}
	// The policy may itself read or update the store. Recheck session state at commit.
	out, err := l.PollDeviceChecked(ctx, "device", "tv", "second", time.Minute, func(_ ax.DeviceStatus, g ax.Grant) error {
		return l.RevokeSession(ctx, string(g.SessionRef))
	})
	if err != nil || out.Status != ax.DeviceAccessDenied {
		t.Fatalf("logout: %v %v", out.Status, err)
	}
}

func TestDeviceClientRevision(t *testing.T) {
	ctx := t.Context()
	l := ledger.Ledger{Store: memory.New()}
	client, err := l.SaveClient(ctx, ax.Client{GrantTypes: []ax.GrantType{ax.GrantTypeDeviceCode}, ID: "tv", Enabled: true, Audiences: []string{"api"}, Scopes: []string{"read"}})
	if err != nil {
		t.Fatal(err)
	}
	const code = "BCDF-GHJK"
	if err := l.BeginDevice(ctx, "device", code, client, "api", []string{"read"}, time.Minute, time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := l.SaveClient(ctx, client); err != nil {
		t.Fatal(err)
	}
	if _, found, err := l.LookupDeviceByUserCode(ctx, code); err != nil || found {
		t.Error("stale device request visible", err)
	}
	if ok, err := deviceDecision(ctx, l, code, "sid"); ok || err != ax.ErrDenied {
		t.Fatalf("stale approval: %v %v", ok, err)
	}
}

func TestExpiredDevicePreservesReassignedUserCode(t *testing.T) {
	ctx := t.Context()
	now := time.Unix(1700000000, 0)
	l := ledger.Ledger{Store: memory.New(), Now: func() time.Time { return now }}
	const userCode = "BCDF-GHJK"
	client := registerTestClient(t, l, "tv", ax.GrantTypeDeviceCode)
	begin := func(id string) {
		if err := l.BeginDevice(ctx, id, userCode, client, "api", []string{"read"}, time.Minute, time.Second); err != nil {
			t.Fatal(err)
		}
	}
	begin("old")
	original, ok, err := l.LookupDeviceByUserCode(ctx, userCode)
	if err != nil || !ok {
		t.Fatal(err)
	}
	if ok, err := deviceDecision(ctx, l, userCode, ""); err != nil || !ok {
		t.Fatal("denial", err)
	}
	now = now.Add(time.Minute)
	begin("new")
	replacement, ok, err := l.LookupDeviceByUserCode(ctx, userCode)
	if err != nil || !ok || original.RequestID == replacement.RequestID {
		t.Fatal("device offer identity not replaced")
	}
	if err := l.DecideDevice(ctx, original, nil, nil); !ax.IsDenied(err) {
		t.Fatal("stale offer denied new request", err)
	}
	if res, err := l.PollDevice(ctx, "old", "tv", "at", time.Minute); err != nil || res.Status != ax.DeviceExpired {
		t.Fatal("expired poll", err)
	}
	if _, found, err := l.LookupDeviceByUserCode(ctx, userCode); err != nil || !found {
		t.Fatal("new user code lost", err)
	}
}

func TestExternalDeviceRevision(t *testing.T) {
	ctx := t.Context()
	dir := ledger.Ledger{Store: memory.New()}
	client := registerTestClient(t, dir, "tv", ax.GrantTypeDeviceCode)
	l := ledger.Ledger{Store: memory.New(), Registry: dir}
	const code = "BCDF-GHJK"
	if err := l.BeginDevice(ctx, "device", code, client, "api", []string{"read"}, time.Minute, time.Second); err != nil {
		t.Fatal(err)
	}
	if ok, err := deviceDecision(ctx, l, code, "sid"); !ok || err != nil {
		t.Fatal("approve", err)
	}
	changed := false
	got, err := l.PollDeviceChecked(ctx, "device", "tv", "changed", time.Minute, func(status ax.DeviceStatus, _ ax.Grant) error {
		changed = true
		_, err := dir.SaveClient(ctx, client)
		return err
	})
	if !changed || err != nil || got.Status != ax.DeviceAccessDenied {
		t.Fatalf("registration changed during poll: %v %v", got.Status, err)
	}
	if got, err := l.PollDevice(ctx, "device", "tv", "token", time.Minute); err != nil || got.Status != ax.DeviceAccessDenied {
		t.Fatal("stale client registration", got.Status, err)
	}
}

func deviceDecision(ctx context.Context, l ledger.Ledger, code, ref string) (bool, error) {
	state, ok, err := l.LookupDeviceByUserCode(ctx, code)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, ax.ErrDenied
	}
	var who *ax.Identity
	if ref != "" {
		at := time.Now()
		if l.Now != nil {
			at = l.Now()
		}
		who = &ax.Identity{Subject: "alice", SessionRef: ax.SessionRef(ref), AuthTime: at}
	}
	err = l.DecideDevice(ctx, state, who, state.Scopes)
	return err == nil, err
}

func TestDeviceRechecksExternalRegistrationBeforeDecision(t *testing.T) {
	ctx := t.Context()
	dir := ledger.Ledger{Store: memory.New()}
	client := registerTestClient(t, dir, "tv", ax.GrantTypeDeviceCode)
	book := ledger.Ledger{Store: memory.New(), Registry: dir}
	const code = "BCDF-GHJK"
	if err := book.BeginDevice(ctx, "device", code, client, "api", []string{"read"}, time.Minute, time.Second); err != nil {
		t.Fatal(err)
	}
	request, ok, err := book.LookupDeviceByUserCode(ctx, code)
	if err != nil || !ok {
		t.Fatal("missing offer", err)
	}
	if _, err := dir.SaveClient(ctx, client); err != nil {
		t.Fatal(err)
	}
	who := ax.Identity{Subject: "alice", SessionRef: "s", AuthTime: time.Now()}
	var denial *ax.Denial
	err = book.DecideDevice(ctx, request, &who, request.Scopes)
	if !errors.As(err, &denial) || denial.Reason != ax.ReasonClientChanged {
		t.Fatalf("stale decision: %v", err)
	}
}
