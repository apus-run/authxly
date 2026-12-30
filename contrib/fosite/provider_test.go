package fosite

import (
	"context"
	"net/url"
	"testing"

	ax "github.com/apus-run/authxly"
)

func TestClientBoundary(t *testing.T) {
	ctx := context.Background()
	c := Config{Clients: []Client{{ID: "third", Redirect: "https://app.example.org/cb", Scopes: []string{"read", "openid"}}}}
	q := url.Values{"client_id": {"third"}, "redirect_uri": {"https://app.example.org/cb"}, "scope": {"read"}, "state": {random()}, "code_challenge": {random()}, "code_challenge_method": {"S256"}, "response_type": {"code"}}
	if !c.registered(ctx, q) {
		t.Fatal("custom client")
	}
	for key, value := range map[string]string{"scope": "openid", "response_type": "token", "login_hint": "alice", "redirect_uri": "https://app.example.org/another", "code_challenge_method": "plain"} {
		prev, had := q[key]
		q.Set(key, value)
		if c.registered(ctx, q) {
			t.Fatalf("unexpected Client: %s", key)
		}
		if had {
			q[key] = prev
		} else {
			q.Del(key)
		}
	}
}

func TestIssuerBoundary(t *testing.T) {
	id := ax.Identity{Subject: "alice", SessionRef: "ref"}
	c := Config{Issuer: "https://one.example", Audience: "a"}
	a := proof(c, id, "nonce")
	c.Issuer = "https://two.example"
	if proof(c, id, "nonce") == a {
		t.Fatal("issuer mismatch accepted")
	}
	c.Issuer = "https://one.example"
	id.Subject = "bob"
	if proof(c, id, "nonce") == a {
		t.Fatal("subject mismatch accepted")
	}
}

func TestGrantRegistration(t *testing.T) {
	const callback = "https://rp.example/cb"
	cfg := Config{Issuer: "https://id.example", Audience: "api", lookup: func(_ context.Context, id string) (ax.ClientView, bool, error) {
		return ax.ClientView{ID: id, Enabled: true, RedirectURIs: []string{callback}, Scopes: []string{"read"}, Audiences: []string{"api", "reports"}}, true, nil
	}}
	for _, tc := range []struct {
		kind, audience, redirect, scope string
		allowed                         bool
	}{
		{"", "api", callback, "read", true},
		{"", "api", "", "read", false},
		{"unknown", "api", "", "read", false},
		{ax.GrantTypeDeviceCode, "api", "", "read", true},
		{ax.GrantTypeDeviceCode, "reports", "", "read", false},
		{ax.GrantTypeTokenExchange, "reports", "", "read", true},
		{ax.GrantTypeTokenExchange, "other", "", "read", false},
		{ax.GrantTypeTokenExchange, "reports", "", "write", false},
	} {
		rec := record{Version: 1, GrantType: tc.kind, Issuer: cfg.Issuer, Audience: tc.audience, ClientID: "app",
			Code: snapshot{Subject: "alice", Scopes: []string{tc.scope}, Form: url.Values{"redirect_uri": {tc.redirect}}}}
		if ok, err := cfg.acceptsCtx(t.Context(), rec); err != nil || ok != tc.allowed {
			t.Errorf("registration %+v: accepted=%v, err=%v", tc, ok, err)
		}
	}
}
