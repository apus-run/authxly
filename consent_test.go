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

func TestRememberedConsentCoversAndExpiryBoundary(t *testing.T) {
	now := time.Date(2026, 12, 27, 1, 0, 0, 0, time.UTC)
	rc := ax.RememberedConsent{
		Scopes:    []string{"openid", "profile"},
		ExpiresAt: now.Add(time.Hour),
	}

	if !rc.Covers([]string{"openid"}, now) {
		t.Fatalf("expected subset scope to be covered")
	}
	if !rc.Covers([]string{"openid", "profile"}, now) {
		t.Fatalf("expected exact scopes to be covered")
	}
	if rc.Covers([]string{"openid", "profile", "email"}, now) {
		t.Fatalf("expected scope escalation to fail coverage")
	}
	if rc.Covers(nil, now) || rc.Covers([]string{""}, now) {
		t.Fatalf("expected empty scope request to fail coverage")
	}
	// Exact expiry boundary (now == ExpiresAt) must be invalid (A26).
	if rc.Covers([]string{"openid"}, now.Add(time.Hour)) {
		t.Fatalf("expected consent to expire at exact ExpiresAt boundary")
	}
	if rc.Covers([]string{"openid"}, now.Add(time.Hour+time.Second)) {
		t.Fatalf("expected consent to expire after ExpiresAt")
	}
}

func TestLedgerConsentStoreLifecycleAndInvalidation(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 27, 2, 0, 0, 0, time.UTC)
	store := memory.New()
	l := ledger.Ledger{
		Store:  store,
		Issuer: "https://id.example.org",
		Now:    func() time.Time { return now },
	}
	cs := l.ConsentStore()

	// Register a managed client view.
	client, err := l.SaveClient(ctx, ax.Client{GrantTypes: []ax.GrantType{ax.GrantTypeAuthorizationCode},
		ID:           "web",
		Enabled:      true,
		RedirectURIs: []string{"https://rp.example.org/callback"},
		Scopes:       []string{"openid", "profile", "email"},
		Audiences:    []string{"api"},
	})
	if err != nil {
		t.Fatalf("SaveClient: %v", err)
	}

	key, ok, err := l.ConsentKeyFor(ctx, "u1", "web", "api")
	if err != nil || !ok || key.ClientRevision != client.Revision {
		t.Fatalf("ConsentKeyFor = (%+v, %v, %v), want rev %q", key, ok, err, client.Revision)
	}

	// Save remembered consent for openid + profile.
	if err := cs.Save(ctx, key, ax.RememberedConsent{
		Scopes:    []string{"openid", "profile"},
		ExpiresAt: now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, found, err := cs.Find(ctx, key)
	if err != nil || !found {
		t.Fatalf("Find = (%+v, %v, %v), want found", got, found, err)
	}
	if !got.Covers([]string{"openid", "profile"}, now) {
		t.Fatalf("expected remembered consent to cover openid profile")
	}
	if got.Covers([]string{"openid", "profile", "email"}, now) {
		t.Fatalf("expected scope escalation to require re-consent")
	}

	// Client revision bump invalidates prior remembered consent and rejects stale saves.
	updatedClient, err := l.SaveClient(ctx, client)
	if err != nil {
		t.Fatalf("SaveClient update: %v", err)
	}
	if _, found, err := cs.Find(ctx, key); err != nil || found {
		t.Fatalf("expected stale client revision consent to be invalid, got found=%v err=%v", found, err)
	}
	if err := cs.Save(ctx, key, ax.RememberedConsent{
		Scopes:    []string{"openid"},
		ExpiresAt: now.Add(time.Hour),
	}); !errors.Is(err, ax.ErrConflict) {
		t.Fatalf("expected ErrConflict on stale revision save, got %v", err)
	}

	// Save under new revision, then verify RevokeSubject invalidates it.
	key2, ok, err := l.ConsentKeyFor(ctx, "u1", "web", "api")
	if err != nil || !ok || key2.ClientRevision != updatedClient.Revision {
		t.Fatalf("ConsentKeyFor after bump = (%+v, %v, %v)", key2, ok, err)
	}
	if err := cs.Save(ctx, key2, ax.RememberedConsent{
		Scopes:    []string{"openid", "profile"},
		ExpiresAt: now.Add(2 * time.Hour),
	}); err != nil {
		t.Fatalf("Save rev2: %v", err)
	}
	if err := l.RevokeSubject(ctx, "u1"); err != nil {
		t.Fatalf("RevokeSubject: %v", err)
	}
	if _, found, err := cs.Find(ctx, key2); err != nil || found {
		t.Fatalf("expected RevokeSubject to invalidate remembered consent, got found=%v err=%v", found, err)
	}

	// Save again, then test explicit Delete (idempotent) + outbox events.
	if err := cs.Save(ctx, key2, ax.RememberedConsent{
		Scopes:    []string{"openid"},
		ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("Save after revoke: %v", err)
	}
	if err := cs.Delete(ctx, key2); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if err := cs.Delete(ctx, key2); err != nil {
		t.Fatalf("idempotent Delete: %v", err)
	}
	if _, found, err := cs.Find(ctx, key2); err != nil || found {
		t.Fatalf("expected deleted consent to be absent, got found=%v err=%v", found, err)
	}

	// Verify expiry boundary and Cleanup physical removal.
	if err := cs.Save(ctx, key2, ax.RememberedConsent{
		Scopes:    []string{"openid"},
		ExpiresAt: now.Add(30 * time.Minute),
	}); err != nil {
		t.Fatalf("Save for cleanup: %v", err)
	}
	now = now.Add(30 * time.Minute)
	if _, found, err := cs.Find(ctx, key2); err != nil || found {
		t.Fatalf("expected expired consent to be hidden at exact boundary")
	}
	// Advance past earlier FIFO head (24h TTL) so the expiry queue drains and removes expired records.
	now = now.Add(24 * time.Hour)
	removed, err := l.Cleanup(ctx, 100)
	if err != nil || removed < 1 {
		t.Fatalf("Cleanup = (%d, %v), want >= 1", removed, err)
	}

	// Verify outbox recorded consent.saved and consent.revoked events.
	var kinds []string
	_, err = l.DeliverEvents(ctx, 100, func(_ context.Context, evt ax.Event) error {
		kinds = append(kinds, evt.Kind)
		return nil
	})
	if err != nil {
		t.Fatalf("DeliverEvents: %v", err)
	}
	hasSaved, hasRevoked := false, false
	for _, k := range kinds {
		if k == ax.EventConsentSaved {
			hasSaved = true
		}
		if k == ax.EventConsentRevoked {
			hasRevoked = true
		}
	}
	if !hasSaved || !hasRevoked {
		t.Fatalf("expected consent.saved and consent.revoked events, got %v", kinds)
	}
}

func TestApproveSilentAndFromLogin(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 27, 3, 0, 0, 0, time.UTC)
	l := ledger.Ledger{
		Store:  memory.New(),
		Issuer: "https://id.example.org",
		Now:    func() time.Time { return now },
	}
	web, err := l.SaveClient(ctx, ax.Client{GrantTypes: []ax.GrantType{ax.GrantTypeAuthorizationCode},
		ID:           "web",
		Enabled:      true,
		RedirectURIs: []string{"https://rp.example.org/callback"},
		Scopes:       []string{"openid", "profile"},
		Audiences:    []string{"api"},
	})
	if err != nil {
		t.Fatalf("SaveClient: %v", err)
	}

	access := ax.Access{Subject: "u1", ClientID: "web", Audience: "api", Scopes: []string{"openid", "profile"}}
	ok, err := l.ApproveSilent(ctx, "code-silent-1", "sess-1", []byte(`{"v":1}`), access, "https://rp.example.org/callback")
	if err != nil || !ok {
		t.Fatalf("ApproveSilent = (%v, %v), want true", ok, err)
	}
	grant, body, err := l.CodeGrant(ctx, "code-silent-1")
	ref := string(grant.SessionRef)
	if err != nil || ref != "sess-1" || string(body) != `{"v":1}` {
		t.Fatalf("Code = (%q, %q, %v)", ref, string(body), err)
	}
	published, err := l.Publish(ctx, "code-silent-1", "sess-1", "tok-silent-1")
	if err != nil || !published {
		t.Fatalf("Publish = (%v, %v), want true", published, err)
	}
	if token, err := l.InspectAccessToken(ctx, "tok-silent-1"); err != nil || token.SessionRef != "sess-1" {
		t.Fatalf("InspectAccessToken = (%q, %v), want sess-1", token.SessionRef, err)
	}

	// ApproveSilentFromLogin consumes the login interaction atomically and prevents replay.
	if err := l.BeginLogin(ctx, "login-1", "browser-1", web, "api", "client_id=web", false, nil, now); err != nil {
		t.Fatalf("BeginLogin: %v", err)
	}
	// Wrong browser must fail without consuming login interaction.
	if ok, err := l.ApproveSilentFromLogin(ctx, "login-1", "wrong-browser", "code-login-bad", "sess-1", []byte(`{"v":1}`), access, "https://rp.example.org/callback"); err != nil || ok {
		t.Fatalf("expected wrong browser to fail, got (%v, %v)", ok, err)
	}
	// Matching browser succeeds and consumes login-1.
	if ok, err := l.ApproveSilentFromLogin(ctx, "login-1", "browser-1", "code-login-ok", "sess-1", []byte(`{"v":1}`), access, "https://rp.example.org/callback"); err != nil || !ok {
		t.Fatalf("ApproveSilentFromLogin = (%v, %v), want true", ok, err)
	}
	if _, found, err := l.PeekLogin(ctx, "login-1", "browser-1"); err != nil || found {
		t.Fatalf("expected login-1 to be consumed, got found=%v err=%v", found, err)
	}
	// Replay fails.
	if ok, err := l.ApproveSilentFromLogin(ctx, "login-1", "browser-1", "code-login-replay", "sess-1", []byte(`{"v":1}`), access, "https://rp.example.org/callback"); err != nil || ok {
		t.Fatalf("expected login replay to fail, got (%v, %v)", ok, err)
	}

	// Blocked session cannot issue silent grants.
	if err := l.RevokeSession(ctx, "sess-1"); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	if ok, err := l.ApproveSilent(ctx, "code-blocked", "sess-1", []byte(`{"v":1}`), access, "https://rp.example.org/callback"); err != nil || ok {
		t.Fatalf("expected blocked session to fail ApproveSilent, got (%v, %v)", ok, err)
	}
}
