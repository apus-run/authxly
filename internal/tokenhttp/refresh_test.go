package tokenhttp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/internal/protocol"
	"github.com/apus-run/authxly/internal/tokenhttp"
	"github.com/apus-run/authxly/storage/memory"
)

func TestRefreshTokenIntrospectAndRevoke(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	book := ledger.Ledger{Store: store, Issuer: "https://id.example.org"}
	now := time.Now()

	if _, err := book.SaveClient(ctx, ax.Client{ID: "app-a", Enabled: true, GrantTypes: []ax.GrantType{ax.GrantTypeAuthorizationCode, ax.GrantTypeRefreshToken}, RedirectURIs: []string{"https://app.example.com/cb"}, Scopes: []string{"case.read", "offline_access"}, Audiences: []string{"orders-api"}}); err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(ax.Access{
		Subject:  "u1",
		ClientID: "app-a",
		Audience: "orders-api",
		Scopes:   []string{"case.read", "offline_access"},
	})
	if err := book.BeginAccess(ctx, "p1", "sess1", "proof1", "scope=case.read+offline_access", now, ax.Access{
		Subject:  "u1",
		ClientID: "app-a",
		Audience: "orders-api",
		Scopes:   []string{"case.read", "offline_access"},
	}, "https://app.example.com/cb"); err != nil {
		t.Fatalf("BeginAccess: %v", err)
	}
	if ok, err := book.Approve(ctx, "c1", "sess1", payload, "p1"); err != nil || !ok {
		t.Fatalf("Approve: ok=%v err=%v", ok, err)
	}
	if ok, err := book.PublishWithRefresh(ctx, ledger.RefreshIssue{GrantID: "c1", SessionRef: "sess1", AccessHash: "at1", FamilyID: "fam1", RefreshHash: "rt1", TTL: time.Hour, Offline: true, OfflineSurvivesLogout: true}); err != nil || !ok {
		t.Fatalf("PublishWithRefresh: ok=%v err=%v", ok, err)
	}

	sessionAlive := true
	policyAllows := true
	svc := tokenhttp.Service{
		Host: protocol.Host{
			Store: store,
			Browser: protocol.Browser{
				Status: ax.StatusFunc(func(context.Context, ax.SessionRef, ax.SubjectID) (bool, error) { return sessionAlive, nil }),
				Policy: ax.PolicyFunc(func(context.Context, ax.Access) (bool, error) { return policyAllows, nil }),
			},
			Tokens: ax.Tokens{
				Refresh: &ax.RefreshConfig{OfflineSurvivesLogout: true},
				ResourceAuth: func(_ context.Context, id, secret string) (string, error) {
					if id == "res-orders" && secret == "res-secret" {
						return "orders-api", nil
					}
					if id == "res-other" && secret == "res-secret" {
						return "other-api", nil
					}
					return "", ax.ErrDenied
				},
			},
		},
		Issuer: func(*http.Request) string { return "https://id.example.org" },
		Client: func(_ context.Context, id, secret string) error {
			if (id == "app-a" || id == "app-b") && secret == "client-secret" {
				return nil
			}
			return ax.ErrDenied
		},
		Resolve: func(raw string) (string, string) { return raw, "" },
	}

	introspect := func(resID, tok string) map[string]any {
		t.Helper()
		form := url.Values{"token": {tok}}.Encode()
		req := httptest.NewRequest("POST", "/introspect", strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(resID, "res-secret")
		w := httptest.NewRecorder()
		svc.Handler(false).ServeHTTP(w, req)
		if w.Code != 200 {
			t.Fatalf("introspect status=%d body=%s", w.Code, w.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		return out
	}

	// 1. Active refresh token introspection.
	res := introspect("res-orders", "rt1")
	if active, _ := res["active"].(bool); !active || res["token_type"] != "refresh_token" || res["sub"] != "u1" {
		t.Fatalf("expected active refresh_token introspection, got %v", res)
	}

	// A provider-only observer must not change the local registration.
	svc.Host.ClientRegistry = book
	svc.Host.Store = ax.Observer(func(context.Context, ax.Observation) {}).Store(store)
	for _, key := range []string{"at1", "rt1"} {
		if v := introspect("res-orders", key); v["active"] != true || v["sub"] != "u1" {
			t.Fatalf("observer changed introspection: %v", v)
		}
	}
	svc.Host.Store = store

	// 2. Audience isolation.
	if active, _ := introspect("res-other", "rt1")["active"].(bool); active {
		t.Fatalf("wrong audience must see active=false")
	}

	// 3. Central logout: offline_access with OfflineSurvivesLogout=true stays active while policy allows.
	sessionAlive = false
	if err := book.RevokeSession(ctx, "sess1"); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	if active, _ := introspect("res-orders", "rt1")["active"].(bool); !active {
		t.Fatalf("offline refresh token should survive central logout")
	}
	if active, _ := introspect("res-orders", "at1")["active"].(bool); !active {
		t.Fatalf("offline access token should survive central logout")
	}

	// 4. Policy denial immediately deactivates offline tokens.
	policyAllows = false
	if active, _ := introspect("res-orders", "rt1")["active"].(bool); active {
		t.Fatalf("policy denial must deactivate offline refresh token")
	}
	policyAllows = true

	// 5. Non-owning client revoke is a 200 no-op; owning client revoke revokes entire family.
	revoke := func(clientID, tok string) {
		t.Helper()
		form := url.Values{"token": {tok}}.Encode()
		req := httptest.NewRequest("POST", "/revoke", strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(clientID, "client-secret")
		w := httptest.NewRecorder()
		svc.Handler(true).ServeHTTP(w, req)
		if w.Code != 200 {
			t.Fatalf("revoke status=%d body=%s", w.Code, w.Body.String())
		}
	}
	revoke("app-b", "rt1")
	if active, _ := introspect("res-orders", "rt1")["active"].(bool); !active {
		t.Fatalf("non-owner revoke must not revoke family")
	}
	revoke("app-a", "rt1")
	if active, _ := introspect("res-orders", "rt1")["active"].(bool); active {
		t.Fatalf("owner revoke must revoke refresh token")
	}
	if active, _ := introspect("res-orders", "at1")["active"].(bool); active {
		t.Fatalf("owner refresh revoke must also invalidate derived access token")
	}
}
