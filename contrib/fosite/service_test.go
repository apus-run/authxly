package fosite_test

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

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/contrib/fosite"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/storage/memory"
)

func TestServiceOnly(t *testing.T) {
	const issuer = "https://id.example"
	const secret = "client-secret-used-only-in-tests-123"
	cfg := fosite.ServiceConfig{
		Issuer:   issuer,
		Audience: "orders",
		Clients: testDirectory(t, []ax.StaticClient{
			{
				Secret: secret,
				Client: ax.Client{
					Revision:   "v1",
					Enabled:    true,
					GrantTypes: []ax.GrantType{ax.GrantTypeClientCredentials},
					Audiences:  []string{"orders"},
					ID:         "worker",
					Scopes:     []string{"read", "write", "openid"},
				},
			},
		}...),
		Store: memory.New(),
		Allow: func(_ context.Context, s ax.ServiceIdentity) (bool, error) {
			return s.ClientID == "worker" && s.Audience == "orders" && slices.Equal(s.Scopes, []string{"read"}), nil
		},
		ResourceAuth: func(_ context.Context, id, key string) (string, error) {
			if id == "api" && key == secret {
				return "orders", nil
			}
			return "", ax.ErrDenied
		},
	}
	if _, err := fosite.New(nil, fosite.Config{}); err == nil {
		t.Fatal("New must still require browser dependencies")
	}
	h, err := fosite.NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	type requestKey struct{}
	ctx := context.WithValue(t.Context(), requestKey{}, "service")
	request := func(path, id string, form url.Values, want int) map[string]any {
		t.Helper()
		method := http.MethodGet
		if form != nil {
			method = http.MethodPost
		}
		r := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if id != "" {
			r.SetBasicAuth(id, secret)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s returned %d, want %d", path, w.Code, want)
		}
		if path == "/token" && w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("token response missing no-store")
		}
		var out map[string]any
		if want != 404 && w.Body.Len() > 0 {
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
		}
		return out
	}
	meta := request("/.well-known/oauth-authorization-server", "", nil, 200)
	if meta["issuer"] != issuer || meta["token_endpoint"] != issuer+"/token" || meta["introspection_endpoint"] != issuer+"/introspect" || meta["revocation_endpoint"] != issuer+"/revoke" {
		t.Fatal("incomplete OAuth metadata")
	}
	grants, _ := meta["grant_types_supported"].([]any)
	if len(grants) != 1 || grants[0] != "client_credentials" || meta["authorization_endpoint"] != nil || meta["jwks_uri"] != nil {
		t.Fatal("unexpected browser capabilities")
	}
	for _, path := range []string{"/.well-known/openid-configuration", "/authorize", "/approve", "/authorize/resume", "/jwks", "/userinfo", "/logout", "/device/authorize", "/par"} {
		request(path, "", nil, 404)
	}
	for _, grant := range []string{"authorization_code", "refresh_token", ax.GrantTypeTokenExchange, ax.GrantTypeDeviceCode} {
		if request("/token", "worker", url.Values{"grant_type": {grant}}, 400)["error"] != "unsupported_grant_type" {
			t.Errorf("unexpected response for %s", grant)
		}
	}
	explicit := url.Values{"grant_type": {"client_credentials"}, "scope": {"read"}, "resource": {"orders"}}
	if request("/token", "worker", explicit, 400)["error"] != "invalid_target" {
		t.Fatal("accepted explicit non-URI default")
	}
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {"write"}}
	if request("/token", "", form, 401)["error"] != "invalid_client" {
		t.Fatal("missing Basic authentication")
	}
	for _, scope := range []string{"", "openid", "other", "read read"} {
		if request("/token", "worker", url.Values{"grant_type": {"client_credentials"}, "scope": {scope}}, 400)["error"] != "invalid_scope" {
			t.Errorf("expected invalid_scope for %q", scope)
		}
	}
	if request("/token", "worker", form, 400)["error"] != "access_denied" {
		t.Fatal("expected policy denial")
	}
	form.Set("scope", "read")
	result := request("/token", "worker", form, 200)
	token, _ := result["access_token"].(string)
	if token == "" || result["token_type"] != "Bearer" || result["scope"] != "read" || result["expires_in"] != float64(600) || result["id_token"] != nil || result["refresh_token"] != nil {
		t.Fatal("unexpected service token response")
	}
	check := url.Values{"token": {token}}
	info := request("/introspect", "api", check, 200)
	if info["active"] != true || info["client_id"] != "worker" || info["sub"] != nil {
		t.Fatal("expected a live service identity")
	}
	// A registration in a different directory must not affect this token.
	book := ledger.Ledger{Store: cfg.Store, Issuer: issuer}
	_, err = book.SaveClient(t.Context(), ax.Client{
		ID:         "worker",
		GrantTypes: []ax.GrantType{ax.GrantTypeClientCredentials},
		Enabled:    true,
		Scopes:     []string{"read"},
		Audiences:  []string{"orders"},
	})
	if err != nil {
		t.Fatal(err)
	}
	hash, err := ax.HashClientSecret(secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := book.SaveClientSecrets(t.Context(), "worker", []ax.ClientSecret{{ID: "current", Hash: hash}}); err != nil {
		t.Fatal(err)
	}
	if request("/introspect", "api", check, 200)["active"] != true {
		t.Fatal("unrelated ledger registration overrode static directory")
	}
	lookups := 0
	cfg.Clients = testRegistry{
		lookup: func(ctx context.Context, id string) (ax.Client, bool, error) {
			lookups++
			if ctx.Value(requestKey{}) != "service" {
				t.Error("client lookup lost request context")
			}
			return book.LookupClient(ctx, id)
		},
		verify: book.VerifyClientSecret,
	}
	h, err = fosite.NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if request("/introspect", "api", check, 200)["active"] != false {
		t.Fatal("old token survived directory change")
	}
	result = request("/token", "worker", form, 200)
	token, _ = result["access_token"].(string)
	if token == "" {
		t.Fatal("missing dynamic service token")
	}
	check.Set("token", token)
	lookups = 0
	if request("/introspect", "api", check, 200)["active"] != true || lookups != 1 {
		t.Fatal("introspection must check the live registration")
	}
	lookups = 0
	request("/revoke", "worker", check, 200)
	if lookups != 1 {
		t.Errorf("revocation performed %d directory lookups, want only client authentication", lookups)
	}
	if request("/introspect", "api", check, 200)["active"] != false {
		t.Fatal("revoked token still active")
	}
}

func TestServiceRequirements(t *testing.T) {
	cfg := fosite.ServiceConfig{
		Issuer:   "https://op.example",
		Audience: "api",
		Clients: testDirectory(t, []ax.StaticClient{
			{
				Secret: strings.Repeat("s", 32),
				Client: ax.Client{
					Revision:   "v1",
					Enabled:    true,
					GrantTypes: []ax.GrantType{ax.GrantTypeClientCredentials},
					Audiences:  []string{"api"},
					ID:         "worker",
					Scopes:     []string{"read"},
				},
			},
		}...),
	}
	allow := func(context.Context, ax.ServiceIdentity) (bool, error) { return true, nil }
	var missing *memory.Store
	cfg.Store = memory.New()
	if h, err := fosite.NewService(cfg); err == nil || h != nil {
		t.Fatal("accepted missing policy")
	}
	cfg.Allow = allow
	cfg.Store = missing
	if h, err := fosite.NewService(cfg); err == nil || h != nil {
		t.Fatal("accepted typed nil store")
	}
	cfg.Store = memory.New()
	cfg.Clients = testDirectory(t, ax.StaticClient{Client: ax.Client{
		ID:           "public",
		Public:       true,
		Revision:     "1",
		Enabled:      true,
		GrantTypes:   []ax.GrantType{ax.GrantTypeAuthorizationCode},
		RedirectURIs: []string{"https://rp.example/cb"},
		Scopes:       []string{"read"},
		Audiences:    []string{"api"},
	}})
	if _, err := fosite.NewService(cfg); err == nil {
		t.Fatal("accepted public client")
	}
}

func TestDynamicServiceClient(t *testing.T) {
	cfg := fosite.ServiceConfig{Issuer: "https://issuer.example", Audience: "orders"}
	var updateDuringPolicy bool
	view := ax.Client{
		ID:         "batch",
		Revision:   "v1",
		GrantTypes: []ax.GrantType{ax.GrantTypeClientCredentials},
		Enabled:    true,
		Scopes:     []string{"read"},
		Audiences:  []string{"orders"},
	}
	cfg.Store = memory.New()
	cfg.Allow = func(_ context.Context, svc ax.ServiceIdentity) (bool, error) {
		if updateDuringPolicy {
			view.Revision = "v2"
		}
		return svc.ClientID == "batch", nil
	}
	if _, err := fosite.NewService(cfg); err != nil {
		t.Fatalf("default local directory: %v", err)
	}
	cfg.Clients = testRegistry{
		lookup: func(_ context.Context, id string) (ax.Client, bool, error) { return view, id == "batch", nil },
		verify: func(_ context.Context, id, secret string) error {
			if id != "batch" || secret != "fixture" {
				return ax.ErrDenied
			}
			return nil
		},
	}
	h, err := fosite.NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, secret   string
		public, update bool
		want           int
	}{
		{"missing secret", "", false, false, 401},
		{"wrong secret", "wrong", false, false, 401},
		{"public", "fixture", true, false, 401},
		{"confidential", "fixture", false, false, 200},
		{"changed during policy", "fixture", false, true, 400},
	} {
		view.Public = tc.public
		view.GrantTypes = []ax.GrantType{ax.GrantTypeClientCredentials}
		if tc.public {
			view.GrantTypes = []ax.GrantType{ax.GrantTypeDeviceCode}
		}
		updateDuringPolicy = tc.update
		r := httptest.NewRequest("POST", "/token", strings.NewReader("grant_type=client_credentials&scope=read"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetBasicAuth("batch", tc.secret)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, w.Code, tc.want)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/.well-known/oauth-authorization-server", nil))
	var meta map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &meta); err != nil {
		t.Fatal(err)
	}
	if meta["introspection_endpoint"] != nil || meta["revocation_endpoint"] != nil {
		t.Fatal("metadata advertised unavailable resource endpoints")
	}
	for _, path := range []string{"/introspect", "/revoke"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", path, nil))
		if w.Code != 404 {
			t.Errorf("%s enabled without ResourceAuth", path)
		}
	}
}

type uncertainStore struct {
	ax.Store
	commits int
}

func (s *uncertainStore) Update(ctx context.Context, fn func(ax.Tx) error) error {
	if err := s.Store.Update(ctx, fn); err != nil {
		return err
	}
	s.commits++
	return errors.Join(ax.ErrCommitUnknown, ax.ErrDenied)
}

func TestServiceUnknownCommit(t *testing.T) {
	store := &uncertainStore{Store: memory.New()}
	cfg := fosite.ServiceConfig{
		Issuer:   "https://op.example",
		Audience: "api",
		Clients: testDirectory(t, []ax.StaticClient{{
			Secret: strings.Repeat("s", 32),
			Client: ax.Client{
				Revision:   "v1",
				Enabled:    true,
				GrantTypes: []ax.GrantType{ax.GrantTypeClientCredentials},
				Audiences:  []string{"api"},
				ID:         "worker",
				Scopes:     []string{"read"},
			},
		}}...),
	}
	cfg.Store = store
	cfg.Allow = func(context.Context, ax.ServiceIdentity) (bool, error) { return true, nil }
	h, err := fosite.NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/token", strings.NewReader("grant_type=client_credentials&scope=read"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetBasicAuth("worker", strings.Repeat("s", 32))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if store.commits != 1 || w.Code != 503 || w.Body.String() != `{"error":"temporarily_unavailable"}` {
		t.Fatalf("ambiguous commit: %d commits, HTTP %d, expected only temporarily_unavailable", store.commits, w.Code)
	}
}

type testRegistry struct {
	lookup func(context.Context, string) (ax.Client, bool, error)
	verify func(context.Context, string, string) error
}

func (r testRegistry) Client(c context.Context, id ax.ClientID) (ax.Client, error) {
	v, ok, err := r.lookup(c, string(id))
	if err == nil && !ok {
		err = ax.ErrNotFound
	}
	return v, err
}
func (r testRegistry) VerifySecret(c context.Context, id ax.ClientID, secret string) error {
	return r.verify(c, string(id), secret)
}

func TestServiceIssuerPath(t *testing.T) {
	const issuer = "https://op.example/t/acme"
	h, err := fosite.NewService(fosite.ServiceConfig{
		Issuer:   issuer,
		Audience: "api",
		Store:    memory.New(),
		Clients: testDirectory(t, []ax.StaticClient{{
			Secret: strings.Repeat("s", 32),
			Client: ax.Client{
				ID:         "m",
				Revision:   "1",
				Enabled:    true,
				GrantTypes: []ax.GrantType{ax.GrantTypeClientCredentials},
				Audiences:  []string{"api"},
				Scopes:     []string{"read"},
			},
		}}...),
		Allow: func(context.Context, ax.ServiceIdentity) (bool, error) { return true, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"/token", "/t/acme2/token", "/t/acme/.well-known/oauth-authorization-server", "/.well-known/oauth-authorization-server", "/t%2Facme/token", "/t/acme/../other/token"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", target, nil))
		if w.Code != 404 {
			t.Fatal(target, w.Code)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/.well-known/oauth-authorization-server/t/acme", nil))
	var m map[string]any
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &m) != nil || m["issuer"] != issuer || m["token_endpoint"] != issuer+"/token" {
		t.Fatal(w.Code, m)
	}
	req := httptest.NewRequest("POST", issuer+"/token", strings.NewReader("grant_type=client_credentials&scope=read"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("m", strings.Repeat("s", 32))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
}

func testDirectory(t *testing.T, clients ...ax.StaticClient) ax.ClientRegistry {
	t.Helper()
	r, err := ax.NewStaticClients(clients...)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
