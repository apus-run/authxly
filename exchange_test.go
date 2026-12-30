package authxly_test

import (
	"context"
	"errors"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/memory"
)

func TestTokenExchangePolicyAndScopeGuard(t *testing.T) {
	ctx := context.Background()

	// Disabled when Exchange is nil.
	var empty ax.Dependencies
	if _, err := empty.AuthorizeExchange(ctx, ax.TokenExchangeRequest{
		ClientID: "svc-a", Subject: "u1", TargetAudience: "api-b",
	}); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("nil Exchange must fail closed, got %v", err)
	}

	// Scope escalation guard: policy cannot return scope not in RequestedScopes.
	deps := ax.Dependencies{
		Exchange: &ax.ExchangeConfig{
			Allow: func(context.Context, ax.TokenExchangeRequest) (ax.TokenExchangeDecision, bool, error) {
				return ax.TokenExchangeDecision{
					Audience: "api-b",
					Scopes:   []string{"read", "admin"},
				}, true, nil
			},
		},
	}
	_, err := deps.AuthorizeExchange(ctx, ax.TokenExchangeRequest{
		ClientID:        "svc-a",
		Subject:         "u1",
		SourceScopes:    []string{"read", "admin"},
		TargetAudience:  "api-b",
		RequestedScopes: []string{"read"},
	})
	if !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("expected ErrDenied on scope escalation beyond RequestedScopes, got %v", err)
	}

	// Prevent minting openid when source token lacked openid.
	depsOpenID := ax.Dependencies{
		Exchange: &ax.ExchangeConfig{
			Allow: func(context.Context, ax.TokenExchangeRequest) (ax.TokenExchangeDecision, bool, error) {
				return ax.TokenExchangeDecision{
					Audience: "api-b",
					Scopes:   []string{"openid"},
				}, true, nil
			},
		},
	}
	if _, err := depsOpenID.AuthorizeExchange(ctx, ax.TokenExchangeRequest{
		ClientID:       "svc-a",
		Subject:        "u1",
		SourceScopes:   []string{"read"},
		TargetAudience: "api-b",
	}); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("expected ErrDenied when minting openid without source openid, got %v", err)
	}

	// Delegation rejected when AllowDelegation is false.
	depsNoDel := ax.Dependencies{
		Exchange: &ax.ExchangeConfig{
			AllowDelegation: false,
			Allow: func(context.Context, ax.TokenExchangeRequest) (ax.TokenExchangeDecision, bool, error) {
				return ax.TokenExchangeDecision{Audience: "api-b", Scopes: []string{"read"}}, true, nil
			},
		},
	}
	if _, err := depsNoDel.AuthorizeExchange(ctx, ax.TokenExchangeRequest{
		ClientID:       "svc-a",
		Subject:        "u1",
		ActorSubject:   "svc-actor",
		TargetAudience: "api-b",
	}); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("expected ErrDenied when delegation is disabled, got %v", err)
	}

	// Valid narrowed exchange succeeds with default TTL and defensive Act copy.
	depsOK := ax.Dependencies{
		Exchange: &ax.ExchangeConfig{
			AllowDelegation: true,
			AccessTTL:       3 * time.Minute,
			Allow: func(context.Context, ax.TokenExchangeRequest) (ax.TokenExchangeDecision, bool, error) {
				return ax.TokenExchangeDecision{
					Audience: "api-b",
					Scopes:   []string{"read"},
					Act:      map[string]any{"sub": "svc-actor"},
				}, true, nil
			},
		},
	}
	dec, err := depsOK.AuthorizeExchange(ctx, ax.TokenExchangeRequest{
		ClientID:        "svc-a",
		Subject:         "u1",
		SourceScopes:    []string{"read", "write"},
		TargetAudience:  "api-b",
		RequestedScopes: []string{"read"},
		ActorSubject:    "svc-actor",
	})
	if err != nil {
		t.Fatalf("valid exchange failed: %v", err)
	}
	if dec.Audience != "api-b" || len(dec.Scopes) != 1 || dec.Scopes[0] != "read" || dec.TTL != 3*time.Minute || dec.Act["sub"] != "svc-actor" {
		t.Fatalf("unexpected decision: %+v", dec)
	}

	// Operational error propagates without being masked as ErrDenied.
	boom := errors.New("policy backend down")
	depsErr := ax.Dependencies{
		Exchange: &ax.ExchangeConfig{
			Allow: func(context.Context, ax.TokenExchangeRequest) (ax.TokenExchangeDecision, bool, error) {
				return ax.TokenExchangeDecision{}, false, boom
			},
		},
	}
	if _, err := depsErr.AuthorizeExchange(ctx, ax.TokenExchangeRequest{
		ClientID: "svc-a", Subject: "u1", TargetAudience: "api-b",
	}); !errors.Is(err, boom) {
		t.Fatalf("expected operational error to propagate, got %v", err)
	}
}

func TestLedgerPublishExchangeAndRevocation(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	l := ax.Ledger{
		Store:  memory.New(),
		Issuer: "https://" + "id.example.org",
		Now:    func() time.Time { return now },
	}

	// Register confidential client allowed for target audience api-b.
	if _, err := l.SaveClient(ctx, ax.ClientView{
		ID:           "svc-a",
		Enabled:      true,
		RedirectURIs: []string{"https://" + "svc-a.example.org/cb"},
		Scopes:       []string{"read"},
		Audiences:    []string{"api-b"},
	}); err != nil {
		t.Fatalf("SaveClient: %v", err)
	}

	// Disallowed target audience is rejected.
	ok, err := l.PublishExchange(ctx, "xg-bad-aud", "xt-bad-aud", "sess-1", "svc-a", "u1", "api-other", []byte(`{"sub":"u1"}`), 5*time.Minute)
	if err != nil || ok {
		t.Fatalf("expected disallowed audience rejected, ok=%v err=%v", ok, err)
	}

	// Valid exchange commits and is inspectable via InspectAccessToken.
	ok, err = l.PublishExchange(ctx, "xg-1", "xt-1", "sess-1", "svc-a", "u1", "api-b", []byte(`{"sub":"u1"}`), 5*time.Minute)
	if err != nil || !ok {
		t.Fatalf("PublishExchange failed: ok=%v err=%v", ok, err)
	}
	ref, body, exp, _, err := l.InspectAccessToken(ctx, "xt-1")
	if err != nil || ref != "sess-1" || string(body) != `{"sub":"u1"}` || !exp.Equal(now.Add(5*time.Minute)) {
		t.Fatalf("InspectAccessToken mismatch: ref=%q body=%q exp=%v err=%v", ref, string(body), exp, err)
	}

	// A26 exact expiration boundary: at now == exp, token is inactive.
	now = now.Add(5 * time.Minute)
	_, body, _, _, err = l.InspectAccessToken(ctx, "xt-1")
	if err != nil || body != nil {
		t.Fatalf("expected token inactive at exact expiry boundary, body=%q err=%v", string(body), err)
	}

	// RevokeSession blocks newly exchanged tokens and invalidates existing ones.
	now = now.Add(-4 * time.Minute)
	ok, err = l.PublishExchange(ctx, "xg-2", "xt-2", "sess-2", "svc-a", "u1", "api-b", []byte(`{"sub":"u1"}`), 5*time.Minute)
	if err != nil || !ok {
		t.Fatalf("PublishExchange 2 failed: ok=%v err=%v", ok, err)
	}
	if err := l.RevokeSession(ctx, "sess-2"); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	_, body, _, _, err = l.InspectAccessToken(ctx, "xt-2")
	if err != nil || body != nil {
		t.Fatalf("expected exchanged token revoked with session, body=%q err=%v", string(body), err)
	}
	ok, err = l.PublishExchange(ctx, "xg-3", "xt-3", "sess-2", "svc-a", "u1", "api-b", []byte(`{"sub":"u1"}`), 5*time.Minute)
	if err != nil || ok {
		t.Fatalf("expected exchange rejected on revoked session, ok=%v err=%v", ok, err)
	}
}

func TestExchangeDecisionBounds(t *testing.T) {
	for _, tc := range []struct {
		name, audience, scope string
		requested             []string
	}{
		{"target", "other", "read", nil},
		{"source", "reports", "write", nil},
		{"duplicate", "reports", "read", []string{"read", "read"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := ax.Dependencies{Exchange: &ax.ExchangeConfig{Allow: func(context.Context, ax.TokenExchangeRequest) (ax.TokenExchangeDecision, bool, error) {
				return ax.TokenExchangeDecision{Audience: tc.audience, Scopes: []string{tc.scope}}, true, nil
			}}}
			_, err := h.AuthorizeExchange(t.Context(), ax.TokenExchangeRequest{ClientID: "app", Subject: "alice", TargetAudience: "reports", SourceScopes: []string{"read"}, RequestedScopes: tc.requested})
			if !errors.Is(err, ax.ErrDenied) {
				t.Fatalf("expected denial, got %v", err)
			}
		})
	}
}

func TestExchangeCleanupAtScheduledTime(t *testing.T) {
	ctx := t.Context()
	now := time.Unix(1700000000, 0)
	l := ax.Ledger{Store: memory.New(), Now: func() time.Time { return now }}
	if ok, err := l.PublishExchange(ctx, "exchange", "at", "sid", "app", "alice", "api", []byte("record"), time.Minute); err != nil || !ok {
		t.Fatal(err)
	}
	now = now.Add(time.Minute + time.Second)
	if _, err := l.Cleanup(ctx, 10); err != nil {
		t.Fatal(err)
	}
	for kind, key := range map[string]string{"grant": "exchange", "token": "at"} {
		if found, err := l.Committed(ctx, kind, key); found || err != nil {
			t.Errorf("%s not collected: %v", kind, err)
		}
	}
}
