package resource

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestExtractBearer(t *testing.T) {
	if _, err := ExtractBearer(nil); !errors.Is(err, ErrMissingToken) {
		t.Fatalf("nil request: got %v, want ErrMissingToken", err)
	}

	// Query and form tokens must never be accepted (RFC 6750 §2.1 only).
	r := httptest.NewRequest(http.MethodGet, "/items?access_token=secret", nil)
	if _, err := ExtractBearer(r); !errors.Is(err, ErrMissingToken) {
		t.Fatalf("query token without header: got %v, want ErrMissingToken", err)
	}

	// Multiple Authorization headers must be rejected.
	r = httptest.NewRequest(http.MethodGet, "/items", nil)
	r.Header.Add("Authorization", "Bearer tok1")
	r.Header.Add("Authorization", "Bearer tok2")
	if _, err := ExtractBearer(r); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("duplicate Authorization headers: got %v, want ErrInvalidToken", err)
	}

	for _, bad := range []string{
		"",
		"Basic dXNlcjpwYXNz",
		"Bearer",
		"Bearer ",
		"Bearer tok with space",
		"Bearer tok\x00nul",
		"Bearer tok\r\n",
	} {
		req := httptest.NewRequest(http.MethodGet, "/items", nil)
		req.Header.Set("Authorization", bad)
		if _, err := ExtractBearer(req); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("Authorization=%q: got %v, want ErrInvalidToken", bad, err)
		}
	}

	// Scheme comparison is case-insensitive per RFC 7235/6750.
	for _, hdr := range []string{"Bearer tok-abc-123_~+/", "bearer tok-lower", "BEARER tok-upper"} {
		req := httptest.NewRequest(http.MethodGet, "/items", nil)
		req.Header.Set("Authorization", hdr)
		tok, err := ExtractBearer(req)
		if err != nil {
			t.Fatalf("Authorization=%q: unexpected err %v", hdr, err)
		}
		_, want, _ := strings.Cut(hdr, " ")
		if tok != want {
			t.Fatalf("Authorization=%q: got %q, want %q", hdr, tok, want)
		}
	}
}

func TestPrincipalContextAndScopes(t *testing.T) {
	if _, ok := FromContext(nil); ok {
		t.Fatal("nil context should not yield principal")
	}
	if _, ok := FromContext(context.Background()); ok {
		t.Fatal("empty context should not yield principal")
	}

	scopes := []string{"orders:read", "orders:write"}
	ctx := WithPrincipal(context.Background(), Principal{
		Subject: "alice",
		Scopes:  scopes,
	})
	// Mutating original slice must not affect stored principal.
	scopes[0] = "mutated"

	p, ok := FromContext(ctx)
	if !ok || p.Subject != "alice" {
		t.Fatalf("FromContext: ok=%v p=%+v", ok, p)
	}
	if !p.HasScope("orders:read") || p.HasScope("") || !p.HasAllScopes("orders:read", "orders:write") || p.HasAllScopes("orders:read", "admin") {
		t.Fatalf("unexpected scope checks: %+v", p.Scopes)
	}
	if !p.HasAnyScope("admin", "orders:write") || p.HasAnyScope("admin") {
		t.Fatalf("unexpected HasAnyScope: %+v", p.Scopes)
	}

	// Mutating returned slice must not affect subsequent reads.
	p.Scopes[0] = "tampered"
	p2, _ := FromContext(ctx)
	if !slices.Equal(p2.Scopes, []string{"orders:read", "orders:write"}) {
		t.Fatalf("context principal was mutated: %+v", p2.Scopes)
	}
}

func TestNewIntrospectorValidation(t *testing.T) {
	httpEndpoint := (&url.URL{Scheme: "http", Host: "127.0.0.1:8080", Path: "/introspect"}).String()
	queryEndpoint := (&url.URL{Scheme: "https", Host: "127.0.0.1:8080", Path: "/introspect", RawQuery: "a=1"}).String()
	fragEndpoint := (&url.URL{Scheme: "https", Host: "127.0.0.1:8080", Path: "/introspect", Fragment: "x"}).String()
	userEndpoint := (&url.URL{Scheme: "https", User: url.User("u"), Host: "127.0.0.1:8080", Path: "/introspect"}).String()
	okEndpoint := (&url.URL{Scheme: "https", Host: "127.0.0.1:8080", Path: "/introspect"}).String()

	cases := []struct {
		name string
		cfg  IntrospectorConfig
	}{
		{"http scheme", IntrospectorConfig{Endpoint: httpEndpoint, ClientID: "rs", Secret: "sec", Audience: "api"}},
		{"query in endpoint", IntrospectorConfig{Endpoint: queryEndpoint, ClientID: "rs", Secret: "sec", Audience: "api"}},
		{"fragment in endpoint", IntrospectorConfig{Endpoint: fragEndpoint, ClientID: "rs", Secret: "sec", Audience: "api"}},
		{"userinfo in endpoint", IntrospectorConfig{Endpoint: userEndpoint, ClientID: "rs", Secret: "sec", Audience: "api"}},
		{"missing client_id", IntrospectorConfig{Endpoint: okEndpoint, Secret: "sec", Audience: "api"}},
		{"missing secret", IntrospectorConfig{Endpoint: okEndpoint, ClientID: "rs", Audience: "api"}},
		{"missing audience", IntrospectorConfig{Endpoint: okEndpoint, ClientID: "rs", Secret: "sec"}},
		{"negative clock skew", IntrospectorConfig{Endpoint: okEndpoint, ClientID: "rs", Secret: "sec", Audience: "api", ClockSkew: -time.Second}},
	}
	for _, tc := range cases {
		if _, err := NewIntrospector(tc.cfg); err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestIntrospectorValidate(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	issuer := (&url.URL{Scheme: "https", Host: "id.example.org"}).String()
	endpoint := issuer + "/introspect"
	var handler http.HandlerFunc
	hc := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			handler(rec, r)
			return rec.Result(), nil
		}),
	}

	makeIntrospector := func(iss string, skew time.Duration) *Introspector {
		t.Helper()
		in, err := NewIntrospector(IntrospectorConfig{
			Endpoint:   endpoint,
			ClientID:   "rs+1",
			Secret:     "sec/ret=1",
			Audience:   "orders-api",
			Issuer:     iss,
			HTTPClient: hc,
			Now:        func() time.Time { return now },
			ClockSkew:  skew,
		})
		if err != nil {
			t.Fatalf("NewIntrospector: %v", err)
		}
		return in
	}

	// 1. Happy path: verifies URL-escaped Basic auth, form body, string aud, scope dedup.
	handler = func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method=%s, want POST", r.Method)
		}
		u, p, ok := r.BasicAuth()
		if !ok {
			t.Error("missing Basic auth")
		}
		gotUser, _ := url.QueryUnescape(u)
		gotPass, _ := url.QueryUnescape(p)
		if gotUser != "rs+1" || gotPass != "sec/ret=1" {
			t.Errorf("Basic auth decoded=%q/%q, want rs+1/sec/ret=1", gotUser, gotPass)
		}
		_ = r.ParseForm()
		if r.PostForm.Get("token") != "tok-1" || r.PostForm.Get("token_type_hint") != "access_token" {
			t.Errorf("unexpected form: %v", r.PostForm)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"active":     true,
			"iss":        issuer,
			"sub":        "alice",
			"client_id":  "web",
			"aud":        "orders-api",
			"scope":      "orders:read orders:write orders:read",
			"token_type": "Bearer",
			"exp":        now.Add(5 * time.Minute).Unix(),
		})
	}

	in := makeIntrospector(issuer, 0)
	p, err := in.Validate(context.Background(), "tok-1")
	if err != nil {
		t.Fatalf("Validate happy path: %v", err)
	}
	if p.Subject != "alice" || p.ClientID != "web" || p.Audience != "orders-api" || p.Issuer != issuer {
		t.Fatalf("unexpected principal: %+v", p)
	}
	if !slices.Equal(p.Scopes, []string{"orders:read", "orders:write"}) {
		t.Fatalf("unexpected scopes: %v", p.Scopes)
	}

	// 2. Array audience is accepted when matching.
	handler = func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"active": true, "iss": issuer, "aud": []string{"other", "orders-api"}, "exp": now.Add(time.Minute).Unix(),
		})
	}
	if _, err := in.Validate(context.Background(), "tok-2"); err != nil {
		t.Fatalf("array audience should match: %v", err)
	}

	// 3. Rejection cases -> ErrInvalidToken.
	invalidPayloads := []struct {
		name    string
		payload map[string]any
	}{
		{"inactive", map[string]any{"active": false}},
		{"wrong aud", map[string]any{"active": true, "iss": issuer, "aud": "billing-api", "exp": now.Add(time.Minute).Unix()}},
		{"wrong iss", map[string]any{"active": true, "iss": issuer + "/other", "aud": "orders-api", "exp": now.Add(time.Minute).Unix()}},
		{"refresh_token type", map[string]any{"active": true, "iss": issuer, "aud": "orders-api", "token_type": "refresh_token", "exp": now.Add(time.Minute).Unix()}},
		{"A26 exact exp boundary", map[string]any{"active": true, "iss": issuer, "aud": "orders-api", "exp": now.Unix()}},
		{"missing exp", map[string]any{"active": true, "iss": issuer, "aud": "orders-api"}},
		{"future nbf", map[string]any{"active": true, "iss": issuer, "aud": "orders-api", "exp": now.Add(time.Hour).Unix(), "nbf": now.Add(time.Minute).Unix()}},
	}
	for _, tc := range invalidPayloads {
		handler = func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(tc.payload)
		}
		if _, err := in.Validate(context.Background(), "tok"); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("%s: got %v, want ErrInvalidToken", tc.name, err)
		}
	}

	// 4. Operational failure cases -> ErrUnavailable (fail closed).
	unavailCases := []struct {
		name string
		fn   http.HandlerFunc
	}{
		{"http 503", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }},
		{"http 401", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) }},
		{"redirect 302", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, issuer+"/other", http.StatusFound) }},
		{"bad json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{not-json")) }},
		{"oversized body", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(strings.Repeat("a", 70*1024))) }},
	}
	for _, tc := range unavailCases {
		handler = tc.fn
		if _, err := in.Validate(context.Background(), "tok"); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: got %v, want ErrUnavailable", tc.name, err)
		}
	}
}

func TestMiddlewareAndRequireScopes(t *testing.T) {
	innerCalled := false
	base := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		innerCalled = true
		p, ok := FromContext(r.Context())
		if !ok {
			t.Error("expected principal in context")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(p.Subject))
	})

	validator := ValidatorFunc(func(_ context.Context, tok string) (Principal, error) {
		switch tok {
		case "valid":
			return Principal{Subject: "alice", Scopes: []string{"orders:read"}}, nil
		case "outage":
			return Principal{}, ErrUnavailable
		case "unexpected-err":
			return Principal{}, errors.New("db timeout")
		default:
			return Principal{}, ErrInvalidToken
		}
	})

	h := Middleware(validator, Options{
		Realm:          `api"quoted`,
		RequiredScopes: []string{"orders:read"},
	})(RequireScopes("orders:write")(base))

	// Missing token -> 401 without error="invalid_token".
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/orders", nil))
	if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != `Bearer realm="apiquoted"` {
		t.Fatalf("missing token: code=%d hdr=%q", w.Code, w.Header().Get("WWW-Authenticate"))
	}

	// Invalid token -> 401 with error="invalid_token".
	w = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/orders", nil)
	req.Header.Set("Authorization", "Bearer bad")
	h.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Header().Get("WWW-Authenticate"), `error="invalid_token"`) {
		t.Fatalf("invalid token: code=%d hdr=%q", w.Code, w.Header().Get("WWW-Authenticate"))
	}

	// Valid token with orders:read, missing route scope orders:write -> 403 insufficient_scope.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/orders", nil)
	req.Header.Set("Authorization", "Bearer valid")
	h.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Header().Get("WWW-Authenticate"), `error="insufficient_scope"`) || !strings.Contains(w.Header().Get("WWW-Authenticate"), `scope="orders:write"`) {
		t.Fatalf("insufficient scope: code=%d hdr=%q", w.Code, w.Header().Get("WWW-Authenticate"))
	}

	// Operational outages -> 503 fail-closed with no-store.
	for _, tok := range []string{"outage", "unexpected-err"} {
		w = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodGet, "/orders", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		h.ServeHTTP(w, req)
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), `"temporarily_unavailable"`) {
			t.Fatalf("outage %q: code=%d cc=%q body=%q", tok, w.Code, w.Header().Get("Cache-Control"), w.Body.String())
		}
	}
	if innerCalled {
		t.Fatal("inner handler must not be called on failed/unavailable requests")
	}

	// Nil validator must fail closed with 503.
	nilH := Middleware(nil)(base)
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/orders", nil)
	req.Header.Set("Authorization", "Bearer valid")
	nilH.ServeHTTP(w, req)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil validator: code=%d, want 503", w.Code)
	}

	// RequireScopes without Middleware fails closed with 401.
	bare := RequireScopes("orders:read")(base)
	w = httptest.NewRecorder()
	bare.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/orders", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("RequireScopes without principal: code=%d, want 401", w.Code)
	}

	// Authorized request reaches inner handler with verified Principal.
	okH := Middleware(validator)(RequireScopes("orders:read")(base))
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/orders", nil)
	req.Header.Set("Authorization", "Bearer valid")
	okH.ServeHTTP(w, req)
	if w.Code != http.StatusOK || w.Body.String() != "alice" || !innerCalled {
		t.Fatalf("authorized request: code=%d body=%q called=%v", w.Code, w.Body.String(), innerCalled)
	}
}

func TestTypedNilValidator(t *testing.T) {
	var v *Introspector
	for _, validator := range []Validator{v, ValidatorFunc(nil)} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Authorization", "Bearer fixture")
		Middleware(validator)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("unexpected dispatch") })).ServeHTTP(w, r)
		if w.Code != 503 {
			t.Fatalf("got %d", w.Code)
		}
	}
}

func TestSubsecondSkew(t *testing.T) {
	epoch := time.Unix(1800000000, 0)
	now := epoch
	hc := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		_ = json.NewEncoder(w).Encode(map[string]any{"active": true, "aud": "api", "nbf": epoch.Unix(), "exp": epoch.Unix() + 1})
		return w.Result(), nil
	})}
	v, err := NewIntrospector(IntrospectorConfig{Endpoint: "https://op.example/introspect", Audience: "api", ClientID: "rs", Secret: "fixture", HTTPClient: hc, ClockSkew: 500 * time.Millisecond, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		offset time.Duration
		valid  bool
	}{
		{-500*time.Millisecond - 1, false}, {-500 * time.Millisecond, true}, {time.Second, true}, {1500*time.Millisecond - 1, true}, {1500 * time.Millisecond, false},
	} {
		now = epoch.Add(tc.offset)
		_, err := v.Validate(t.Context(), "fixture")
		if tc.valid && err != nil || !tc.valid && !errors.Is(err, ErrInvalidToken) {
			t.Errorf("offset=%s: %v", tc.offset, err)
		}
	}
}
