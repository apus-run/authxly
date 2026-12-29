package authxly_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	ax "github.com/apus-run/authxly"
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

func TestDependenciesCustomClaimsAndChain(t *testing.T) {
	ctx := t.Context()

	// Nil ClaimsSource returns (nil, nil).
	var empty ax.Dependencies
	if c, err := empty.CustomClaims(ctx, ax.ClaimsRequest{Subject: "u1"}); err != nil || c != nil {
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

	deps := ax.Dependencies{
		ClaimsSource: ax.ChainClaims(nil, layer1, layer2),
	}

	scopes := []string{"openid", "profile"}
	idClaims, err := deps.CustomClaims(ctx, ax.ClaimsRequest{
		Subject:       "alice",
		ClientID:      "web",
		Audience:      "api",
		GrantedScopes: scopes,
		Target:        ax.ClaimsTargetIDToken,
	})
	if err != nil {
		t.Fatalf("CustomClaims(IDToken): %v", err)
	}
	if scopes[0] != "openid" {
		t.Fatal("caller GrantedScopes was mutated")
	}
	if len(idClaims) != 2 || idClaims["tenant_id"] != "t-1" || idClaims["role"] != "editor" {
		t.Fatalf("unexpected IDToken claims: %+v", idClaims)
	}

	uiClaims, err := deps.CustomClaims(ctx, ax.ClaimsRequest{
		Subject:       "alice",
		ClientID:      "web",
		Audience:      "api",
		GrantedScopes: scopes,
		Target:        ax.ClaimsTargetUserInfo,
	})
	if err != nil {
		t.Fatalf("CustomClaims(UserInfo): %v", err)
	}
	if len(uiClaims) != 3 || uiClaims["locale"] != "zh-CN" {
		t.Fatalf("unexpected UserInfo claims: %+v", uiClaims)
	}

	// Operational error fails closed and short-circuits later layers (A11).
	boom := errors.New("profile service down")
	calledAfter := false
	failing := ax.Dependencies{
		ClaimsSource: ax.ChainClaims(
			ax.ClaimsSourceFunc(func(context.Context, ax.ClaimsRequest) (map[string]any, error) {
				return nil, boom
			}),
			ax.ClaimsSourceFunc(func(context.Context, ax.ClaimsRequest) (map[string]any, error) {
				calledAfter = true
				return map[string]any{"x": 1}, nil
			}),
		),
	}
	if _, err := failing.CustomClaims(ctx, ax.ClaimsRequest{Subject: "alice"}); !errors.Is(err, boom) || calledAfter {
		t.Fatalf("expected short-circuit boom error: err=%v calledAfter=%v", err, calledAfter)
	}

	// Cancelled context fails fast.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := deps.CustomClaims(cctx, ax.ClaimsRequest{Subject: "alice"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context: got %v, want context.Canceled", err)
	}
}
