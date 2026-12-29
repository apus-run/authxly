package providertest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/memory"
)

const (
	testIssuer       = "https://" + "id.example.org"
	testClientID     = "web-app"
	testClientSecret = "0123456789abcdef0123456789abcdef"
	testRedirectURI  = testIssuer + "/cb"
	testResID        = "res-api"
	testResSecret    = "fedcba9876543210fedcba9876543210"
)

type codeRecord struct {
	Subject     string `json:"sub"`
	ClientID    string `json:"client_id"`
	RedirectURI string `json:"redirect_uri"`
	Challenge   string `json:"challenge"`
	Nonce       string `json:"nonce"`
	Scope       string `json:"scope"`
}

func shaHex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func newTestProvider(t *testing.T) (http.Handler, ax.Provider, ax.Routes) {
	t.Helper()
	store := memory.New()
	ledger := ax.Ledger{Store: store, Issuer: testIssuer}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                           testIssuer,
			"authorization_endpoint":           testIssuer + "/authorize",
			"token_endpoint":                   testIssuer + "/token",
			"jwks_uri":                         testIssuer + "/jwks",
			"userinfo_endpoint":                testIssuer + "/userinfo",
			"introspection_endpoint":           testIssuer + "/introspect",
			"revocation_endpoint":              testIssuer + "/revoke",
			"response_types_supported":         []string{"code"},
			"code_challenge_methods_supported": []string{"S256"},
			"authorization_response_iss_parameter_supported": true,
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA",
				"kid": "k1",
				"use": "sig",
				"alg": "RS256",
				"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
				"e":   "AQAB",
			}},
		})
	})
	mux.HandleFunc("GET /authorize", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		q, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(q["client_id"]) != 1 || len(q["redirect_uri"]) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if q.Get("client_id") != testClientID || q.Get("redirect_uri") != testRedirectURI {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("state") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if strings.Contains(q.Get("scope"), "openid") && q.Get("nonce") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		handle := "h-" + shaHex(q.Get("state"))[:12]
		if err := ledger.Begin(r.Context(), shaHex(handle), "sess-1", "proof-1", q.Encode(), time.Now()); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("X-Test-Handle", handle)
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("POST /approve", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		_ = r.ParseForm()
		handle := r.FormValue("id")
		decision := r.FormValue("decision")
		rawQ, _, err := ledger.Pending(r.Context(), shaHex(handle), "sess-1", "proof-1")
		if err != nil || rawQ == "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		q, _ := url.ParseQuery(rawQ)
		if decision == "deny" {
			dest, err := ledger.Deny(r.Context(), shaHex(handle), "sess-1", "proof-1", q.Get("redirect_uri"), q.Get("state"))
			if err != nil {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			u, _ := url.Parse(dest)
			uq := u.Query()
			uq.Set("iss", testIssuer)
			u.RawQuery = uq.Encode()
			http.Redirect(w, r, u.String(), http.StatusSeeOther)
			return
		}
		code := "code-" + shaHex(handle)[:16]
		rec, _ := json.Marshal(codeRecord{
			Subject:     "alice",
			ClientID:    q.Get("client_id"),
			RedirectURI: q.Get("redirect_uri"),
			Challenge:   q.Get("code_challenge"),
			Nonce:       q.Get("nonce"),
			Scope:       q.Get("scope"),
		})
		ok, err := ledger.Approve(r.Context(), shaHex(code), "sess-1", rec, shaHex(handle))
		if err != nil || !ok {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		u, _ := url.Parse(q.Get("redirect_uri"))
		uq := u.Query()
		uq.Set("code", code)
		uq.Set("state", q.Get("state"))
		uq.Set("iss", testIssuer)
		u.RawQuery = uq.Encode()
		http.Redirect(w, r, u.String(), http.StatusSeeOther)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_request"}`))
			return
		}
		_ = r.ParseForm()
		if r.FormValue("grant_type") != "authorization_code" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"unsupported_grant_type"}`))
			return
		}
		cid, csec, ok := r.BasicAuth()
		if !ok || cid != testClientID || csec != testClientSecret {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
			return
		}
		code := r.FormValue("code")
		ref, body, err := ledger.Code(r.Context(), shaHex(code))
		if err != nil || body == nil {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		var rec codeRecord
		_ = json.Unmarshal(body, &rec)
		sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != rec.Challenge {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		tok := "at-" + shaHex(code + r.FormValue("code_verifier"))[:24]
		published, err := ledger.Publish(r.Context(), shaHex(code), ref, shaHex(tok))
		if err != nil || !published {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": tok,
			"token_type":   "Bearer",
			"expires_in":   600,
			"id_token":     "jwt-placeholder-token",
		})
	})
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || raw == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="authxly"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, body, err := ledger.Token(r.Context(), shaHex(raw))
		if err != nil || body == nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="authxly", error="invalid_token"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"sub":"alice"}`))
	})
	mux.HandleFunc("/introspect", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		id, sec, ok := r.BasicAuth()
		if !ok || id != testResID || sec != testResSecret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"active":false}`))
	})
	mux.HandleFunc("/revoke", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		id, sec, ok := r.BasicAuth()
		if !ok || id != testClientID || sec != testClientSecret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	routes := ax.Routes{Authorize: "/authorize", Token: "/token", UserInfo: "/userinfo"}
	prov, err := routes.Bind(mux)
	if err != nil {
		t.Fatal(err)
	}
	return mux, prov, routes
}

func TestProviderTestSuiteSelfCheck(t *testing.T) {
	handler, prov, routes := newTestProvider(t)

	RunProviderContract(t, prov, routes)
	Run(t, Harness{
		Issuer:  testIssuer,
		Handler: handler,
		Client: ClientConfig{
			ID:          testClientID,
			Secret:      testClientSecret,
			RedirectURI: testRedirectURI,
			Scopes:      []string{"openid", "profile"},
		},
		ResourceClient: &ClientConfig{
			ID:     testResID,
			Secret: testResSecret,
		},
		Approve: func(t *testing.T, client *http.Client, authorizeResp *http.Response) *http.Response {
			t.Helper()
			defer authorizeResp.Body.Close()
			handle := authorizeResp.Header.Get("X-Test-Handle")
			if handle == "" {
				t.Fatalf("missing X-Test-Handle (status=%d)", authorizeResp.StatusCode)
			}
			form := url.Values{"id": {handle}}.Encode()
			req, _ := http.NewRequest(http.MethodPost, testIssuer+"/approve", strings.NewReader(form))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			return resp
		},
		Deny: func(t *testing.T, client *http.Client, authorizeResp *http.Response) *http.Response {
			t.Helper()
			defer authorizeResp.Body.Close()
			handle := authorizeResp.Header.Get("X-Test-Handle")
			form := url.Values{"id": {handle}, "decision": {"deny"}}.Encode()
			req, _ := http.NewRequest(http.MethodPost, testIssuer+"/approve", strings.NewReader(form))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			return resp
		},
	})
}
