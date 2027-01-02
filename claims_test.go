package authxly_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/protocol"
)

func TestReservedClaims19FieldGuard(t *testing.T) {
	want := []string{
		"acr", "act", "amr", "at_hash", "aud", "auth_time", "azp",
		"c_hash", "client_id", "events", "exp", "iat", "iss",
		"jti", "nbf", "nonce", "scope", "sid", "sub",
	}
	got := ax.ReservedClaims()
	if len(got) != 19 || !slices.Equal(got, want) {
		t.Fatalf("ReservedClaims() = %v (len=%d), want %v (len=19)", got, len(got), want)
	}
	// Mutating returned slice must not affect internal guard.
	got[0] = "mutated"
	if ax.ReservedClaims()[0] != "acr" {
		t.Fatal("ReservedClaims() returned aliased slice")
	}

	raw := map[string]any{
		"":           "empty-key-must-be-stripped",
		"tenant_id":  "t-42",
		"department": "legal",
	}
	for _, name := range want {
		if !ax.IsReservedClaim(name) {
			t.Errorf("IsReservedClaim(%q) = false, want true", name)
		}
		raw[name] = "spoofed-" + name
	}
	if ax.IsReservedClaim("tenant_id") || ax.IsReservedClaim("name") || ax.IsReservedClaim("email") {
		t.Fatal("non-reserved claim marked as reserved")
	}

	clean := ax.SanitizeClaims(raw)
	if len(clean) != 2 || clean["tenant_id"] != "t-42" || clean["department"] != "legal" {
		t.Fatalf("SanitizeClaims = %+v, want only tenant_id and department", clean)
	}
	for _, name := range want {
		if _, exists := clean[name]; exists {
			t.Errorf("reserved claim %q leaked through SanitizeClaims", name)
		}
	}
	if ax.SanitizeClaims(map[string]any{"sub": "spoof", "iss": "evil"}) != nil {
		t.Fatal("SanitizeClaims of only reserved claims should return nil")
	}
}

func TestDependenciesResolveClaimsAndChain(t *testing.T) {
	ctx := t.Context()

	// Nil ClaimsSource returns (nil, nil).
	var empty protocol.Host
	if c, err := empty.ResolveClaims(ctx, ax.ClaimsRequest{Subject: "u1"}); err != nil || c != nil {
		t.Fatalf("nil ClaimsSource = (%v, %v), want (nil, nil)", c, err)
	}

	layer1 := ax.ClaimsSourceFunc(func(_ context.Context, req ax.ClaimsRequest) (map[string]any, error) {
		// Mutate GrantedScopes to confirm defensive copying.
		if len(req.GrantedScopes) > 0 {
			req.GrantedScopes[0] = "mutated"
		}
		return map[string]any{
			"sub":       "spoofed-sub",
			"tenant_id": "t-1",
			"role":      "viewer",
		}, nil
	})
	layer2 := ax.ClaimsSourceFunc(func(_ context.Context, req ax.ClaimsRequest) (map[string]any, error) {
		out := map[string]any{
			"iss":  "https://evil.example",
			"role": "editor", // overrides layer1
		}
		if req.Target == ax.ClaimsTargetUserInfo {
			out["locale"] = "zh-CN"
		}
		return out, nil
	})

	deps := protocol.Host{Claims: ax.ChainClaims(nil, layer1, layer2)}

	scopes := []string{"openid", "profile"}
	idClaims, err := deps.ResolveClaims(ctx, ax.ClaimsRequest{
		Subject:       "alice",
		ClientID:      "web",
		Audience:      "api",
		GrantedScopes: scopes,
		Target:        ax.ClaimsTargetIDToken,
	})
	if err != nil {
		t.Fatalf("ResolveClaims(IDToken): %v", err)
	}
	if scopes[0] != "openid" {
		t.Fatal("caller GrantedScopes was mutated")
	}
	if len(idClaims) != 2 || idClaims["tenant_id"] != "t-1" || idClaims["role"] != "editor" {
		t.Fatalf("unexpected IDToken claims: %+v", idClaims)
	}

	uiClaims, err := deps.ResolveClaims(ctx, ax.ClaimsRequest{
		Subject:       "alice",
		ClientID:      "web",
		Audience:      "api",
		GrantedScopes: scopes,
		Target:        ax.ClaimsTargetUserInfo,
	})
	if err != nil {
		t.Fatalf("ResolveClaims(UserInfo): %v", err)
	}
	if len(uiClaims) != 3 || uiClaims["locale"] != "zh-CN" {
		t.Fatalf("unexpected UserInfo claims: %+v", uiClaims)
	}

	// Operational error fails closed and short-circuits later layers (A11).
	boom := errors.New("profile service down")
	calledAfter := false
	failing := protocol.Host{
		Claims: ax.ChainClaims(
			ax.ClaimsSourceFunc(func(context.Context, ax.ClaimsRequest) (map[string]any, error) {
				return nil, boom
			}),
			ax.ClaimsSourceFunc(func(context.Context, ax.ClaimsRequest) (map[string]any, error) {
				calledAfter = true
				return map[string]any{"x": 1}, nil
			}),
		),
	}
	if _, err := failing.ResolveClaims(ctx, ax.ClaimsRequest{Subject: "alice"}); !errors.Is(err, boom) || calledAfter {
		t.Fatalf("expected short-circuit boom error: err=%v calledAfter=%v", err, calledAfter)
	}

	// Cancelled context fails fast.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := deps.ResolveClaims(cctx, ax.ClaimsRequest{Subject: "alice"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context: got %v, want context.Canceled", err)
	}
}

func TestScopeGatedClaims(t *testing.T) {
	calls := 0
	verified := true
	profile := ax.ReadProfile(func(_ context.Context, subject, client string, scopes []string) (ax.Profile, error) {
		if subject != "alice" || client != "web" {
			t.Fatal(subject, client)
		}
		calls++
		scopes[0] = "changed"
		return ax.Profile{Name: "Alice", Email: "alice@example.org", EmailVerified: &verified}, nil
	})
	h := protocol.Host{Claims: profile}
	for _, scopes := range [][]string{{"openid"}, {"openid", "profile"}, {"openid", "email"}, {"openid", "profile", "email"}} {
		claims, err := h.ResolveClaims(t.Context(), ax.ClaimsRequest{Subject: "alice", ClientID: "web", GrantedScopes: scopes, Target: ax.ClaimsTargetUserInfo})
		if err != nil || scopes[0] != "openid" || (claims["name"] == "Alice") != slices.Contains(scopes, "profile") || (claims["email"] == "alice@example.org") != slices.Contains(scopes, "email") || (claims["email_verified"] == true) != slices.Contains(scopes, "email") {
			t.Fatal(err, scopes, claims)
		}
	}
	if calls != 3 {
		t.Fatal(calls)
	}
	h.Claims = ax.ClaimsSourceFunc(func(_ context.Context, r ax.ClaimsRequest) (map[string]any, error) {
		r.GrantedScopes[0] = "email"
		return map[string]any{"name": "Alice", "email": "private", "email_verified": true, "tenant": "ok", "sub": "wrong"}, nil
	})
	claims, err := h.ResolveClaims(t.Context(), ax.ClaimsRequest{GrantedScopes: []string{"openid"}, Target: ax.ClaimsTargetIDToken})
	if err != nil || len(claims) != 1 || claims["tenant"] != "ok" {
		t.Fatal(err, claims)
	}
}
