package tokenhttp_test

import (
	"context"
	"encoding/json"
	"errors"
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

func TestServiceTokenIntrospectAndRevoke(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	allow := true
	allowErr := error(nil)

	deps := protocol.Host{
		Store: store,
		Tokens: ax.Tokens{
			ResourceAuth: func(_ context.Context, id, secret string) (string, error) {
				if secret != "rs-secret" {
					return "", ax.ErrDenied
				}
				if id == "rs-api" {
					return "case-api", nil
				}
				if id == "rs-other" {
					return "other-api", nil
				}
				return "", ax.ErrDenied
			},
			AllowService: func(_ context.Context, id ax.ServiceIdentity) (bool, error) {
				if allowErr != nil {
					return false, allowErr
				}
				return allow && id.ClientID == "svc-a" && id.Audience == "case-api", nil
			},
		},
	}

	book := ledger.Ledger{Store: store, Issuer: "https://id.example.org"}
	if _, err := book.SaveClient(ctx, ax.Client{ID: "svc-a", Enabled: true, GrantTypes: []ax.GrantType{ax.GrantTypeClientCredentials}, RedirectURIs: []string{"https://app.example.com/cb"}, Scopes: []string{"case.read"}, Audiences: []string{"case-api"}}); err != nil {
		t.Fatal(err)
	}
	if ok, err := book.PublishService(ctx, ledger.ServiceIssue{AccessHash: "tok-svc-1", Identity: ax.ServiceIdentity{ClientID: "svc-a", Audience: "case-api", Scopes: []string{"case.read"}}, TTL: 10 * time.Minute}); err != nil || !ok {
		t.Fatalf("PublishService: ok=%v err=%v", ok, err)
	}

	svc := tokenhttp.Service{
		Host:   deps,
		Issuer: func(*http.Request) string { return "https://id.example.org" },
		Client: func(_ context.Context, id, secret string) error {
			if secret == "client-secret" && (id == "svc-a" || id == "svc-other") {
				return nil
			}
			return ax.ErrDenied
		},
		Resolve: func(raw string) (string, string) { return raw, "" },
	}

	post := func(h http.Handler, user, pw, tok string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(url.Values{"token": {tok}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(user, pw)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	introspect := svc.Handler(false)
	revoke := svc.Handler(true)

	// 1. Active service token introspection omits "sub" and returns client_id/aud/scope.
	rec := post(introspect, "rs-api", "rs-secret", "tok-svc-1")
	if rec.Code != http.StatusOK {
		t.Fatalf("introspect status = %d body=%s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if body["active"] != true || body["client_id"] != "svc-a" || body["aud"] != "case-api" || body["scope"] != "case.read" {
		t.Fatalf("unexpected active introspection: %+v", body)
	}
	if _, hasSub := body["sub"]; hasSub {
		t.Fatalf("machine token must not forge sub claim: %+v", body)
	}

	// 2. Wrong audience returns inactive without disclosure.
	rec = post(introspect, "rs-other", "rs-secret", "tok-svc-1")
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"active":false}` {
		t.Fatalf("wrong audience = (%d, %q)", rec.Code, rec.Body.String())
	}

	// 3. Dynamic AllowService denial turns token inactive; dependency error returns 503.
	allow = false
	rec = post(introspect, "rs-api", "rs-secret", "tok-svc-1")
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"active":false}` {
		t.Fatalf("denied policy = (%d, %q)", rec.Code, rec.Body.String())
	}
	allowErr = errors.New("authzly unavailable")
	rec = post(introspect, "rs-api", "rs-secret", "tok-svc-1")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("dependency failure status = %d, want 503", rec.Code)
	}
	allowErr = nil
	allow = true

	// 4. Other client cannot revoke svc-a's token; svc-a can revoke it.
	rec = post(revoke, "svc-other", "client-secret", "tok-svc-1")
	if rec.Code != http.StatusOK {
		t.Fatalf("non-owner revoke status = %d", rec.Code)
	}
	rec = post(introspect, "rs-api", "rs-secret", "tok-svc-1")
	if !strings.Contains(rec.Body.String(), `"active":true`) {
		t.Fatalf("token should still be active after non-owner revoke: %s", rec.Body.String())
	}

	rec = post(revoke, "svc-a", "client-secret", "tok-svc-1")
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("owner revoke = (%d, %q)", rec.Code, rec.Body.String())
	}
	rec = post(introspect, "rs-api", "rs-secret", "tok-svc-1")
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"active":false}` {
		t.Fatalf("after owner revoke = (%d, %q)", rec.Code, rec.Body.String())
	}
}
