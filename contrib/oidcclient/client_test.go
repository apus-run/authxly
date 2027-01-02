package oidcclient

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/kv"
	"github.com/apus-run/authxly/storage/memory"
	"github.com/apus-run/authxly/storetest"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// mockUpstreamIdP is an in-process OIDC IdP implementing discovery, JWKS,
// RS256 ID Token signing, PKCE S256 verification, and UserInfo.
type mockUpstreamIdP struct {
	issuer        string
	clientID      string
	clientSecret  string
	key           *rsa.PrivateKey
	kid           string
	now           func() time.Time
	mu            sync.Mutex
	nextClaims    map[string]any
	userInfoSub   string
	userInfoName  string
	userInfoEmail string
	codes         map[string]mockCode
}

type mockCode struct {
	challenge string
	nonce     string
}

func newMockUpstreamIdP(t *testing.T, issuer, clientID, clientSecret string, now func() time.Time) *mockUpstreamIdP {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	return &mockUpstreamIdP{
		issuer:        issuer,
		clientID:      clientID,
		clientSecret:  clientSecret,
		key:           k,
		kid:           "upstream-key-1",
		now:           now,
		userInfoSub:   "upstream-alice",
		userInfoName:  "Alice Upstream",
		userInfoEmail: "alice@example.org",
		codes:         make(map[string]mockCode),
	}
}

func (m *mockUpstreamIdP) issueCode(challenge, nonce string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	code := "code-" + randomToken()[:16]
	m.codes[code] = mockCode{challenge: challenge, nonce: nonce}
	return code
}

func (m *mockUpstreamIdP) httpClient() *http.Client {
	return &http.Client{Transport: roundTripFunc(m.handle)}
}

func (m *mockUpstreamIdP) handle(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		rec.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(rec).Encode(map[string]any{
			"issuer":                                m.issuer,
			"authorization_endpoint":                m.issuer + "/authorize",
			"token_endpoint":                        m.issuer + "/token",
			"jwks_uri":                              m.issuer + "/jwks",
			"userinfo_endpoint":                     m.issuer + "/userinfo",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	case "/jwks":
		rec.Header().Set("Content-Type", "application/json")
		eBytes := big.NewInt(int64(m.key.PublicKey.E)).Bytes()
		_ = json.NewEncoder(rec).Encode(map[string]any{
			"keys": []map[string]any{
				{
					"kty": "RSA",
					"use": "sig",
					"alg": "RS256",
					"kid": m.kid,
					"n":   base64.RawURLEncoding.EncodeToString(m.key.PublicKey.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(eBytes),
				},
			},
		})
	case "/token":
		id, sec, ok := r.BasicAuth()
		if !ok || id != m.clientID || sec != m.clientSecret {
			rec.WriteHeader(http.StatusUnauthorized)
			_, _ = rec.WriteString(`{"error":"invalid_client"}`)
			return rec.Result(), nil
		}
		body, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(body))
		code := form.Get("code")
		verifier := form.Get("code_verifier")

		m.mu.Lock()
		mc, exists := m.codes[code]
		delete(m.codes, code)
		extra := m.nextClaims
		m.mu.Unlock()

		if !exists {
			rec.WriteHeader(http.StatusBadRequest)
			_, _ = rec.WriteString(`{"error":"invalid_grant"}`)
			return rec.Result(), nil
		}
		sum := sha256.Sum256([]byte(verifier))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != mc.challenge {
			rec.WriteHeader(http.StatusBadRequest)
			_, _ = rec.WriteString(`{"error":"invalid_grant"}`)
			return rec.Result(), nil
		}

		now := m.now().UTC()
		claims := map[string]any{
			"iss":            m.issuer,
			"sub":            "upstream-alice",
			"aud":            m.clientID,
			"iat":            now.Unix(),
			"exp":            now.Add(5 * time.Minute).Unix(),
			"auth_time":      now.Unix(),
			"nonce":          mc.nonce,
			"name":           "Alice Upstream",
			"email":          "alice@example.org",
			"email_verified": true,
		}
		for k, v := range extra {
			claims[k] = v
		}
		idToken := m.signJWT(claims)
		rec.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(rec).Encode(map[string]any{
			"access_token": "upstream-access-token",
			"token_type":   "Bearer",
			"expires_in":   300,
			"id_token":     idToken,
		})
	case "/userinfo":
		m.mu.Lock()
		sub, name, email := m.userInfoSub, m.userInfoName, m.userInfoEmail
		m.mu.Unlock()
		rec.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(rec).Encode(map[string]any{
			"sub":            sub,
			"name":           name,
			"email":          email,
			"email_verified": true,
		})
	default:
		rec.WriteHeader(http.StatusNotFound)
	}
	return rec.Result(), nil
}

func (m *mockUpstreamIdP) signJWT(claims map[string]any) string {
	hdrBytes, _ := json.Marshal(map[string]any{
		"alg": "RS256",
		"typ": "JWT",
		"kid": m.kid,
	})
	payBytes, _ := json.Marshal(claims)
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payBytes)
	h := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, m.key, crypto.SHA256, h[:])
	if err != nil {
		panic(err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestTypedNilStore(t *testing.T) {
	var store *memory.Store
	cfg := Config{Issuer: "https://id.example", RedirectURI: "https://rp.example/cb", ClientID: "app", Public: true, Store: store}
	cfg.HTTPClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("unexpected discovery with a missing store")
		return nil, ErrInvalidConfig
	})}
	if _, err := New(t.Context(), cfg); !errors.Is(err, ErrInvalidConfig) {
		t.Error("nil store accepted")
	}
	l := StoreLinker{Store: store}
	ext := ExternalIdentity{Issuer: "https://id.example", Subject: "user"}
	if _, _, err := l.Lookup(t.Context(), ext); !errors.Is(err, ErrInvalidConfig) {
		t.Error(err)
	}
	if err := l.Link(t.Context(), ext, "alice"); !errors.Is(err, ErrInvalidConfig) {
		t.Error(err)
	}
	if err := l.Unlink(t.Context(), ext); !errors.Is(err, ErrInvalidConfig) {
		t.Error(err)
	}
}

func TestConfigValidation(t *testing.T) {
	store := memory.New()
	baseIssuer := "https://a.example.com"
	baseRedirect := "https://rp.example.org/callback"
	valid := Config{
		Issuer:       baseIssuer,
		ClientID:     "rp-1",
		ClientSecret: "secret-1",
		RedirectURI:  baseRedirect,
		Store:        store,
	}

	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"http issuer", func(c *Config) { c.Issuer = "http:" + "//a.example.com" }},
		{"unclean issuer path", func(c *Config) { c.Issuer = baseIssuer + "/tenant/../other" }},
		{"http redirect", func(c *Config) { c.RedirectURI = "http:" + "//rp.example.org/callback" }},
		{"redirect fragment", func(c *Config) { c.RedirectURI = baseRedirect + "#frag" }},
		{"missing client_id", func(c *Config) { c.ClientID = "" }},
		{"confidential missing secret", func(c *Config) { c.ClientSecret = "" }},
		{"public with secret", func(c *Config) { c.Public = true }},
		{"nil store", func(c *Config) { c.Store = nil }},
		{"missing openid scope", func(c *Config) { c.Scopes = []string{"profile"} }},
		{"symmetric alg HS256", func(c *Config) { c.SupportedSigningAlgs = []string{"HS256"} }},
		{"negative state ttl", func(c *Config) { c.StateTTL = -time.Second }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := valid
			tc.mutate(&cfg)
			if err := validateConfig(&cfg); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("validateConfig(%s) = %v, want ErrInvalidConfig", tc.name, err)
			}
		})
	}
}

func TestClientFullFlowAndSecurityBoundaries(t *testing.T) {
	clock := time.Date(2026, 12, 27, 8, 30, 0, 0, time.UTC)
	nowFn := func() time.Time { return clock }

	const (
		issuer       = "https://a.example.com"
		hostOrigin   = "https://id.example.org"
		clientID     = "authxly-host-rp"
		clientSecret = "super-secret-upstream"
	)
	redirectURI := hostOrigin + "/upstream/callback"

	idp := newMockUpstreamIdP(t, issuer, clientID, clientSecret, nowFn)
	store := kv.Namespace(memory.New(), "upstream/rp")

	client, err := New(context.Background(), Config{
		Name:               "corp-idp",
		Issuer:             issuer,
		ClientID:           clientID,
		ClientSecret:       clientSecret,
		RedirectURI:        redirectURI,
		FetchUserInfo:      true,
		RequireIssuerParam: true,
		Store:              store,
		HTTPClient:         idp.httpClient(),
		Now:                nowFn,
	})
	if err != nil {
		t.Fatalf("New client failed: %v", err)
	}

	startFlow := func(opts StartOptions) (state string, cookie *http.Cookie, authQuery url.Values) {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, hostOrigin+"/upstream/login", nil)
		if err := client.StartLogin(w, r, opts); err != nil {
			t.Fatalf("StartLogin failed: %v", err)
		}
		res := w.Result()
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("StartLogin status = %d, want 303", res.StatusCode)
		}
		if res.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("missing Cache-Control: no-store")
		}
		loc, err := url.Parse(res.Header.Get("Location"))
		if err != nil {
			t.Fatalf("parse redirect Location: %v", err)
		}
		var bindCookie *http.Cookie
		for _, c := range res.Cookies() {
			if c.Name == BrowserCookieName {
				bindCookie = c
			}
		}
		if bindCookie == nil || !bindCookie.Secure || !bindCookie.HttpOnly {
			t.Fatalf("missing or insecure browser binding cookie: %+v", bindCookie)
		}
		q := loc.Query()
		if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("nonce") == "" {
			t.Fatalf("auth redirect missing PKCE S256 or nonce: %v", q)
		}
		return q.Get("state"), bindCookie, q
	}

	t.Run("missing_success_handler_preserves_state", func(t *testing.T) {
		state, cookie, q := startFlow(StartOptions{})
		code := idp.issueCode(q.Get("code_challenge"), q.Get("nonce"))
		callback := func() *http.Request {
			params := url.Values{"code": {code}, "state": {state}, "iss": {issuer}}
			r := httptest.NewRequest("GET", redirectURI+"?"+params.Encode(), nil)
			r.AddCookie(cookie)
			return r
		}
		w := httptest.NewRecorder()
		client.CallbackHandler(nil, nil).ServeHTTP(w, callback())
		if w.Code != http.StatusInternalServerError || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("misconfiguration status=%d headers=%v", w.Code, w.Header())
		}
		var reported error
		client.CallbackHandler(nil, func(_ http.ResponseWriter, _ *http.Request, err error) { reported = err }).ServeHTTP(httptest.NewRecorder(), callback())
		if !errors.Is(reported, ErrInvalidConfig) {
			t.Fatalf("onError: %v", reported)
		}
		var completed bool
		client.CallbackHandler(func(_ http.ResponseWriter, _ *http.Request, _ CallbackResult) { completed = true }, nil).ServeHTTP(httptest.NewRecorder(), callback())
		if !completed {
			t.Fatal("state or code was consumed without a success handler")
		}
	})

	t.Run("abandoned_state_cleanup", func(t *testing.T) {
		start := clock
		defer func() { clock = start }()
		state, _, _ := startFlow(StartOptions{})
		clock = start.Add(defaultStateTTL - time.Nanosecond)
		if n, e := client.Cleanup(t.Context(), 1); e != nil || n != 0 {
			t.Fatal(n, e)
		}
		clock = start.Add(defaultStateTTL)
		if n, e := client.Cleanup(t.Context(), 1); e != nil || n != 1 {
			t.Fatal(n, e)
		}
		if _, e := ax.Get(t.Context(), client.store, stateKey(state)); !errors.Is(e, ax.ErrNotFound) {
			t.Fatal("retained upstream state", e)
		}
	})

	t.Run("state_expires_between_attempts", func(t *testing.T) {
		state, cookie, _ := startFlow(StartOptions{InteractionID: "retry"})
		original := client.store
		before := clock
		defer func() { client.store = original; clock = before }()
		client.store = storetest.RetryOnce(original, func() error { clock = clock.Add(defaultStateTTL); return nil })
		req := httptest.NewRequest(http.MethodGet, redirectURI, nil)
		req.AddCookie(cookie)
		browser, ok := readBrowserCookie(req)
		if !ok {
			t.Fatal("missing browser cookie")
		}
		rec, err := client.consumeState(t.Context(), state, browser)
		if !errors.Is(err, ErrInvalidState) || rec.InteractionID != "" {
			t.Fatal("expired state was returned", err)
		}
	})

	// 1. Happy path via BeginLogin adapter carrying InteractionID + UserInfo sub match.
	t.Run("happy_path_with_interaction_id", func(t *testing.T) {
		state, cookie, q := startFlow(StartOptions{InteractionID: "op-int-42"})
		code := idp.issueCode(q.Get("code_challenge"), q.Get("nonce"))

		cbURL := redirectURI + "?code=" + url.QueryEscape(code) + "&state=" + url.QueryEscape(state) + "&iss=" + url.QueryEscape(issuer)
		r := httptest.NewRequest(http.MethodGet, cbURL, nil)
		r.AddCookie(cookie)
		w := httptest.NewRecorder()

		got, err := client.CompleteCallback(w, r)
		if err != nil {
			t.Fatalf("CompleteCallback failed: %v", err)
		}
		if got.InteractionID != "op-int-42" {
			t.Fatalf("InteractionID = %q, want op-int-42", got.InteractionID)
		}
		if got.Identity.External.Issuer != issuer || got.Identity.External.Subject != "upstream-alice" {
			t.Fatalf("unexpected external identity: %+v", got.Identity.External)
		}
		if got.Identity.Email != "alice@example.org" || got.Identity.EmailVerified == nil || !*got.Identity.EmailVerified {
			t.Fatalf("unexpected email claims: %+v", got.Identity)
		}

		// Replaying the exact same state MUST fail with ErrInvalidState.
		w2 := httptest.NewRecorder()
		if _, err := client.CompleteCallback(w2, r); !errors.Is(err, ErrInvalidState) {
			t.Fatalf("replay err = %v, want ErrInvalidState", err)
		}
	})

	// 2. Missing browser binding cookie MUST fail with ErrInvalidState.
	t.Run("missing_browser_cookie", func(t *testing.T) {
		state, _, q := startFlow(StartOptions{})
		code := idp.issueCode(q.Get("code_challenge"), q.Get("nonce"))
		r := httptest.NewRequest(http.MethodGet, redirectURI+"?code="+code+"&state="+state+"&iss="+url.QueryEscape(issuer), nil)
		if _, err := client.CompleteCallback(httptest.NewRecorder(), r); !errors.Is(err, ErrInvalidState) {
			t.Fatalf("missing cookie err = %v, want ErrInvalidState", err)
		}
	})

	// 3. RFC 9207 iss mismatch MUST fail with ErrIssuerMismatch.
	t.Run("issuer_mismatch", func(t *testing.T) {
		state, cookie, q := startFlow(StartOptions{})
		code := idp.issueCode(q.Get("code_challenge"), q.Get("nonce"))
		r := httptest.NewRequest(http.MethodGet, redirectURI+"?code="+code+"&state="+state+"&iss="+url.QueryEscape(hostOrigin), nil)
		r.AddCookie(cookie)
		if _, err := client.CompleteCallback(httptest.NewRecorder(), r); !errors.Is(err, ErrIssuerMismatch) {
			t.Fatalf("iss mismatch err = %v, want ErrIssuerMismatch", err)
		}
	})

	// 4. Nonce mismatch MUST fail with ErrNonceMismatch.
	t.Run("nonce_mismatch", func(t *testing.T) {
		state, cookie, q := startFlow(StartOptions{})
		code := idp.issueCode(q.Get("code_challenge"), q.Get("nonce"))
		idp.mu.Lock()
		idp.nextClaims = map[string]any{"nonce": "wrong-nonce"}
		idp.mu.Unlock()
		defer func() {
			idp.mu.Lock()
			idp.nextClaims = nil
			idp.mu.Unlock()
		}()
		r := httptest.NewRequest(http.MethodGet, redirectURI+"?code="+code+"&state="+state+"&iss="+url.QueryEscape(issuer), nil)
		r.AddCookie(cookie)
		if _, err := client.CompleteCallback(httptest.NewRecorder(), r); !errors.Is(err, ErrNonceMismatch) {
			t.Fatalf("nonce mismatch err = %v, want ErrNonceMismatch", err)
		}
	})

	// 5. Force re-authentication (prompt=login) rejects stale auth_time.
	t.Run("stale_auth_time_rejected_on_force", func(t *testing.T) {
		state, cookie, q := startFlow(StartOptions{Force: true})
		if q.Get("prompt") != "login" {
			t.Fatalf("expected prompt=login, got %q", q.Get("prompt"))
		}
		code := idp.issueCode(q.Get("code_challenge"), q.Get("nonce"))
		idp.mu.Lock()
		idp.nextClaims = map[string]any{"auth_time": clock.Add(-10 * time.Minute).Unix()}
		idp.mu.Unlock()
		defer func() {
			idp.mu.Lock()
			idp.nextClaims = nil
			idp.mu.Unlock()
		}()
		r := httptest.NewRequest(http.MethodGet, redirectURI+"?code="+code+"&state="+state+"&iss="+url.QueryEscape(issuer), nil)
		r.AddCookie(cookie)
		if _, err := client.CompleteCallback(httptest.NewRecorder(), r); !errors.Is(err, ErrAuthTimeRequired) {
			t.Fatalf("stale auth_time err = %v, want ErrAuthTimeRequired", err)
		}
	})

	// 6. UserInfo sub mismatch MUST fail with ErrSubjectMismatch (SPEC §4.3).
	t.Run("userinfo_sub_mismatch", func(t *testing.T) {
		state, cookie, q := startFlow(StartOptions{})
		code := idp.issueCode(q.Get("code_challenge"), q.Get("nonce"))
		idp.mu.Lock()
		idp.userInfoSub = "different-sub"
		idp.mu.Unlock()
		defer func() {
			idp.mu.Lock()
			idp.userInfoSub = "upstream-alice"
			idp.mu.Unlock()
		}()
		r := httptest.NewRequest(http.MethodGet, redirectURI+"?code="+code+"&state="+state+"&iss="+url.QueryEscape(issuer), nil)
		r.AddCookie(cookie)
		if _, err := client.CompleteCallback(httptest.NewRecorder(), r); !errors.Is(err, ErrSubjectMismatch) {
			t.Fatalf("userinfo sub mismatch err = %v, want ErrSubjectMismatch", err)
		}
	})

	// 7. Exact expiration boundary (A26: now == expires_at is expired).
	t.Run("state_expires_at_exact_boundary", func(t *testing.T) {
		state, cookie, q := startFlow(StartOptions{})
		code := idp.issueCode(q.Get("code_challenge"), q.Get("nonce"))
		clock = clock.Add(defaultStateTTL)
		defer func() { clock = clock.Add(-defaultStateTTL) }()
		r := httptest.NewRequest(http.MethodGet, redirectURI+"?code="+code+"&state="+state+"&iss="+url.QueryEscape(issuer), nil)
		r.AddCookie(cookie)
		if _, err := client.CompleteCallback(httptest.NewRecorder(), r); !errors.Is(err, ErrInvalidState) {
			t.Fatalf("exact expiry boundary err = %v, want ErrInvalidState", err)
		}
	})

	// 8. Upstream error consumes state and returns sanitized UpstreamError.
	t.Run("upstream_error_returned", func(t *testing.T) {
		state, cookie, _ := startFlow(StartOptions{})
		r := httptest.NewRequest(http.MethodGet, redirectURI+"?error=access_denied&error_description=user+cancelled&state="+state, nil)
		r.AddCookie(cookie)
		_, err := client.CompleteCallback(httptest.NewRecorder(), r)
		var upErr *UpstreamError
		if !errors.As(err, &upErr) || upErr.Code != "access_denied" {
			t.Fatalf("upstream error = %v, want *UpstreamError(access_denied)", err)
		}
	})

	// 9. BeginLogin() adapter forwards authxly.FormPrompt cleanly.
	t.Run("begin_login_adapter", func(t *testing.T) {
		maxAge := 60 * time.Second
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, hostOrigin+"/authorize", nil)
		client.BeginLogin()(w, r, ax.FormPrompt{Prompt: ax.Prompt{
			Kind: ax.PromptReauthenticate, ID: "op-int-99",
			ClientID: "web",
			Force:    true,
			MaxAge:   &maxAge,
		}})
		res := w.Result()
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("BeginLogin status = %d, want 303", res.StatusCode)
		}
		loc, _ := url.Parse(res.Header.Get("Location"))
		if !strings.HasPrefix(loc.String(), issuer+"/authorize") {
			t.Fatalf("BeginLogin redirected to %q, want prefix %q", loc.String(), issuer+"/authorize")
		}
		if loc.Query().Get("prompt") != "login" || loc.Query().Get("max_age") != "60" {
			t.Fatalf("BeginLogin missing prompt/max_age: %v", loc.Query())
		}
	})
}
