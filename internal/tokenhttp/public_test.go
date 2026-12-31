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

func TestPublicClientRevokeOwnTokenOnly(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	book := ledger.Ledger{Store: store, Issuer: "https://id.example.org"}
	now := time.Now()

	seed := func(id, code, tok, clientID string) {
		if _, err := book.SaveClient(ctx, ax.Client{ID: ax.ClientID(clientID), Enabled: true, GrantTypes: []ax.GrantType{ax.GrantTypeAuthorizationCode}, RedirectURIs: []string{"https://app.example.com/cb"}, Scopes: []string{"case.read"}, Audiences: []string{"orders-api"}}); err != nil {
			t.Fatal(err)
		}
		payload, _ := json.Marshal(ax.Access{
			Subject:  "u1",
			ClientID: ax.ClientID(clientID),
			Audience: "orders-api",
			Scopes:   []string{"case.read"},
		})
		if err := book.BeginAccess(ctx, id, "sess1", "proof-"+id, "scope=case.read", now, ax.Access{
			Subject:  "u1",
			ClientID: ax.ClientID(clientID),
			Audience: "orders-api",
			Scopes:   []string{"case.read"},
		}, "https://app.example.com/cb"); err != nil {
			t.Fatalf("BeginAccess(%s): %v", id, err)
		}
		if ok, err := book.Approve(ctx, code, "sess1", payload, id); err != nil || !ok {
			t.Fatalf("Approve(%s): ok=%v err=%v", id, ok, err)
		}
		if ok, err := book.Publish(ctx, code, "sess1", tok); err != nil || !ok {
			t.Fatalf("Publish(%s): ok=%v err=%v", id, ok, err)
		}
	}
	seed("p-pub", "c-pub", "at-pub", "spa-app")
	seed("p-conf", "c-conf", "at-conf", "web-app")

	svc := tokenhttp.Service{
		Host: protocol.Host{
			Store: store,
			Browser: protocol.Browser{
				Status: ax.StatusFunc(func(context.Context, ax.SessionRef, ax.SubjectID) (bool, error) { return true, nil }),
				Policy: ax.PolicyFunc(func(context.Context, ax.Access) (bool, error) { return true, nil }),
			},
			Tokens: ax.Tokens{
				ResourceAuth: func(_ context.Context, id, secret string) (string, error) {
					if id == "res-orders" && secret == "res-secret" {
						return "orders-api", nil
					}
					return "", ax.ErrDenied
				},
			},
		},
		Issuer: func(*http.Request) string { return "https://id.example.org" },
		Client: func(_ context.Context, id, secret string) error {
			if id == "web-app" && secret == "web-secret" {
				return nil
			}
			return ax.ErrDenied
		},
		PublicClient: func(_ context.Context, id string) error {
			if id == "spa-app" {
				return nil
			}
			return ax.ErrDenied
		},
		Resolve: func(raw string) (string, string) { return raw, "" },
	}

	introspectActive := func(tok string) bool {
		form := url.Values{"token": {tok}}.Encode()
		req := httptest.NewRequest("POST", "/introspect", strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("res-orders", "res-secret")
		w := httptest.NewRecorder()
		svc.Handler(false).ServeHTTP(w, req)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		active, _ := out["active"].(bool)
		return active
	}

	// Confidential client cannot revoke without Basic auth by passing client_id in form.
	reqBad := httptest.NewRequest("POST", "/revoke", strings.NewReader(url.Values{"token": {"at-conf"}, "client_id": {"web-app"}}.Encode()))
	reqBad.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	wBad := httptest.NewRecorder()
	svc.Handler(true).ServeHTTP(wBad, reqBad)
	if wBad.Code != 401 {
		t.Fatalf("confidential client via public form auth must fail 401, got %d", wBad.Code)
	}

	// Public client cannot revoke confidential client's token (returns 200 no-op).
	reqCross := httptest.NewRequest("POST", "/revoke", strings.NewReader(url.Values{"token": {"at-conf"}, "client_id": {"spa-app"}}.Encode()))
	reqCross.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	wCross := httptest.NewRecorder()
	svc.Handler(true).ServeHTTP(wCross, reqCross)
	if wCross.Code != 200 || !introspectActive("at-conf") {
		t.Fatalf("public client must not revoke another client's token")
	}

	// Public client revokes its own token without secret.
	reqOwn := httptest.NewRequest("POST", "/revoke", strings.NewReader(url.Values{"token": {"at-pub"}, "client_id": {"spa-app"}}.Encode()))
	reqOwn.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	wOwn := httptest.NewRecorder()
	svc.Handler(true).ServeHTTP(wOwn, reqOwn)
	if wOwn.Code != 200 || introspectActive("at-pub") {
		t.Fatalf("public client must be able to revoke its own token")
	}
}
