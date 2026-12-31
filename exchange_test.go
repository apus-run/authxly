package authxly_test

import (
	"context"
	"errors"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/internal/protocol"
	"github.com/apus-run/authxly/storage/memory"
)

func TestTokenExchangePolicyAndScopeGuard(t *testing.T) {
	ctx := context.Background()

	// Disabled when Exchange is nil.
	var empty protocol.Host
	if _, err := empty.AuthorizeExchange(ctx, ax.TokenExchangeRequest{
		ClientID: "svc-a", Subject: "u1", TargetAudience: "api-b",
	}); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("nil Exchange must fail closed, got %v", err)
	}

	// Scope escalation guard: policy cannot return scope not in RequestedScopes.
	deps := protocol.Host{
		Extensions: protocol.Extensions{
			Exchange: &ax.ExchangeConfig{
				Allow: func(context.Context, ax.TokenExchangeRequest) (ax.TokenExchangeDecision, bool, error) {
					return ax.TokenExchangeDecision{
						Audience: "api-b",
						Scopes:   []string{"read", "admin"},
					}, true, nil
				},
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
	depsOpenID := protocol.Host{
		Extensions: protocol.Extensions{
			Exchange: &ax.ExchangeConfig{
				Allow: func(context.Context, ax.TokenExchangeRequest) (ax.TokenExchangeDecision, bool, error) {
					return ax.TokenExchangeDecision{
						Audience: "api-b",
						Scopes:   []string{"openid"},
					}, true, nil
				},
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
	depsNoDel := protocol.Host{
		Extensions: protocol.Extensions{
			Exchange: &ax.ExchangeConfig{
				AllowDelegation: false,
				Allow: func(context.Context, ax.TokenExchangeRequest) (ax.TokenExchangeDecision, bool, error) {
					return ax.TokenExchangeDecision{Audience: "api-b", Scopes: []string{"read"}}, true, nil
				},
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

	// Valid narrowed exchange succeeds with default TTL.
	depsOK := protocol.Host{
		Extensions: protocol.Extensions{
			Exchange: &ax.ExchangeConfig{
				AllowDelegation: true,
				AccessTTL:       3 * time.Minute,
				Allow: func(context.Context, ax.TokenExchangeRequest) (ax.TokenExchangeDecision, bool, error) {
					return ax.TokenExchangeDecision{
						Audience: "api-b",
						Scopes:   []string{"read"},
					}, true, nil
				},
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
	if dec.Audience != "api-b" || len(dec.Scopes) != 1 || dec.Scopes[0] != "read" || dec.TTL != 3*time.Minute {
		t.Fatalf("unexpected decision: %+v", dec)
	}

	// Operational error propagates without being masked as ErrDenied.
	boom := errors.New("policy backend down")
	depsErr := protocol.Host{
		Extensions: protocol.Extensions{
			Exchange: &ax.ExchangeConfig{
				Allow: func(context.Context, ax.TokenExchangeRequest) (ax.TokenExchangeDecision, bool, error) {
					return ax.TokenExchangeDecision{}, false, boom
				},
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
	l := ledger.Ledger{
		Store:  memory.New(),
		Issuer: "https://" + "id.example.org",
		Now:    func() time.Time { return now },
	}

	// Register confidential client allowed for target audience api-b.
	if _, err := l.SaveClient(ctx, ax.Client{GrantTypes: []ax.GrantType{ax.GrantTypeTokenExchange},
		ID:           "svc-a",
		Enabled:      true,
		RedirectURIs: []string{"https://" + "svc-a.example.org/cb"},
		Scopes:       []string{"read"},
		Audiences:    []string{"api-b"},
	}); err != nil {
		t.Fatalf("SaveClient: %v", err)
	}

	issueSource(t, l, "sess-1", "u1", "source1")
	issueSource(t, l, "sess-2", "u1", "source2")
	// Disallowed target audience is rejected.
	ok, err := l.PublishExchange(ctx, ledger.ExchangeIssue{SubjectTokenHash: "source1", GrantID: "xg-bad-aud", AccessHash: "xt-bad-aud", SessionRef: "sess-1", ClientID: "svc-a", Subject: "u1", Audience: "api-other", Scopes: []string{"read"}, TTL: 5 * time.Minute})
	if err != nil || ok.Issued {
		t.Fatalf("expected disallowed audience rejected, ok=%v err=%v", ok, err)
	}

	// Valid exchange commits and is inspectable via InspectAccessToken.
	ok, err = l.PublishExchange(ctx, ledger.ExchangeIssue{SubjectTokenHash: "source1", GrantID: "xg-1", AccessHash: "xt-1", SessionRef: "sess-1", ClientID: "svc-a", Subject: "u1", Audience: "api-b", Scopes: []string{"read"}, TTL: 5 * time.Minute})
	if err != nil || !ok.Issued {
		t.Fatalf("PublishExchange failed: ok=%v err=%v", ok, err)
	}
	token, err := l.InspectAccessToken(ctx, "xt-1")
	if err != nil || token.Subject != "u1" || token.Audience != "api-b" || token.SessionRef != "sess-1" || !token.Expires.Equal(now.Add(5*time.Minute)) {
		t.Fatal("invalid access", token, err)
	}

	// A26 exact expiration boundary: at now == exp, token is inactive.
	now = now.Add(5 * time.Minute)
	token, err = l.InspectAccessToken(ctx, "xt-1")
	if err != nil || token.ID != "" {
		t.Fatalf("expected token inactive at exact expiry boundary, token=%v err=%v", token, err)
	}

	// RevokeSession blocks newly exchanged tokens and invalidates existing ones.
	now = now.Add(-4 * time.Minute)
	ok, err = l.PublishExchange(ctx, ledger.ExchangeIssue{SubjectTokenHash: "source2", GrantID: "xg-2", AccessHash: "xt-2", SessionRef: "sess-2", ClientID: "svc-a", Subject: "u1", Audience: "api-b", Scopes: []string{"read"}, TTL: 5 * time.Minute})
	if err != nil || !ok.Issued {
		t.Fatalf("PublishExchange 2 failed: ok=%v err=%v", ok, err)
	}
	if err := l.RevokeSession(ctx, "sess-2"); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	token, err = l.InspectAccessToken(ctx, "xt-2")
	if err != nil || token.ID != "" {
		t.Fatalf("expected exchanged token revoked with session, token=%v err=%v", token, err)
	}
	ok, err = l.PublishExchange(ctx, ledger.ExchangeIssue{SubjectTokenHash: "source2", GrantID: "xg-3", AccessHash: "xt-3", SessionRef: "sess-2", ClientID: "svc-a", Subject: "u1", Audience: "api-b", Scopes: []string{"read"}, TTL: 5 * time.Minute})
	if err != nil || ok.Issued {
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
			h := protocol.Host{
				Extensions: protocol.Extensions{
					Exchange: &ax.ExchangeConfig{Allow: func(context.Context, ax.TokenExchangeRequest) (ax.TokenExchangeDecision, bool, error) {
						return ax.TokenExchangeDecision{Audience: tc.audience, Scopes: []string{tc.scope}}, true, nil
					}},
				},
			}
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
	l := ledger.Ledger{Store: memory.New(), Now: func() time.Time { return now }}
	registerTestClient(t, l, "app", ax.GrantTypeTokenExchange)
	issueSource(t, l, "sid", "alice", "source3")
	if ok, err := l.PublishExchange(ctx, ledger.ExchangeIssue{SubjectTokenHash: "source3", GrantID: "exchange", AccessHash: "at", SessionRef: "sid", ClientID: "app", Subject: "alice", Audience: "api", Scopes: []string{"read"}, TTL: time.Minute}); err != nil || !ok.Issued {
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

func issueSource(t *testing.T, l ledger.Ledger, ref, subject, hash string) {
	t.Helper()
	ctx := t.Context()
	registerTestClient(t, l, "origin", ax.GrantTypeAuthorizationCode)
	a := ax.Access{Subject: ax.SubjectID(subject), ClientID: "origin", Audience: "api", Scopes: []string{"read"}}
	if ok, err := l.ApproveSilent(ctx, "grant-"+hash, ref, nil, a, "https://app.example/callback"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if ok, err := l.Publish(ctx, "grant-"+hash, ref, hash); !ok || err != nil {
		t.Fatal(ok, err)
	}
}
