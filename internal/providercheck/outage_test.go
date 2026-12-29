package providercheck_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/memory"
	s "github.com/zitadel/oidc/v3/example/server/storage"
	"github.com/zitadel/oidc/v3/pkg/op"
	"golang.org/x/oauth2"
)

// Use an error that is also JSON-serializable, like a structured backend error.
type backendError string

func (e backendError) Error() string { return string(e) }

const unavailable backendError = "private-backend-detail"

type failingKeys struct {
	ax.KeySet
	fail func(string) bool
}

func (k failingKeys) Keys(ctx context.Context) ([]ax.PublicKey, error) {
	if k.fail("jwks") {
		return nil, unavailable
	}
	return k.KeySet.Keys(ctx)
}

func (k failingKeys) SigningKey(ctx context.Context) (ax.SigningKey, error) {
	if k.fail("sign") {
		return ax.SigningKey{}, unavailable
	}
	return k.KeySet.SigningKey(ctx)
}

type failingOP struct {
	op.Storage
	fail func(string) bool
}

func (s failingOP) KeySet(ctx context.Context) ([]op.Key, error) {
	if s.fail("jwks") {
		return nil, unavailable
	}
	return s.Storage.KeySet(ctx)
}

func (s failingOP) SigningKey(ctx context.Context) (op.SigningKey, error) {
	if s.fail("sign") {
		return nil, unavailable
	}
	return s.Storage.SigningKey(ctx)
}

func TestDependencyOutages(t *testing.T) {
	for _, engine := range []string{"fosite", "zitadel"} {
		t.Run(engine, func(t *testing.T) { testOutages(t, engine) })
	}
}

func outageProvider(t *testing.T, engine, issuer, secret string, fail func(string) bool) http.Handler {
	t.Helper()
	deps := ax.Dependencies{
		Store: memory.New(),
		Login: ax.CurrentFunc(func(*http.Request) (ax.Identity, error) {
			if fail("login") {
				return ax.Identity{}, unavailable
			}
			return ax.Identity{Subject: "alice", SessionRef: "sid", AuthTime: time.Now().UTC()}, nil
		}),
		Status: ax.StatusFunc(func(context.Context, string, string) (bool, error) {
			if fail("status") {
				return false, unavailable
			}
			return true, nil
		}),
		Policy: ax.PolicyFunc(func(context.Context, ax.Access) (bool, error) {
			if fail("policy") {
				return false, unavailable
			}
			return true, nil
		}),
		AuthenticateClient: func(_ context.Context, id, pass string) error {
			if fail("client") {
				return unavailable
			}
			if id != "web" || pass != secret {
				return ax.ErrDenied
			}
			return nil
		},
		ResourceAuth: func(ctx context.Context, id, pass string) (string, error) {
			if fail("resource") {
				return "", unavailable
			}
			return resource(ctx, id, pass)
		},
		ReadProfile: func(context.Context, string, string, []string) (ax.Profile, error) {
			if fail("profile") {
				return ax.Profile{}, unavailable
			}
			return ax.Profile{Name: "Alice"}, nil
		},
		Consent: func(w http.ResponseWriter, _ *http.Request, c ax.Consent) { _ = json.NewEncoder(w).Encode(c) },
		Logout: func(w http.ResponseWriter, _ *http.Request, c ax.LogoutConfirmation) {
			_ = json.NewEncoder(w).Encode(c)
		},
		EndSession: func(context.Context, string) error { t.Fatal("unexpected logout"); return nil },
	}
	if engine == "zitadel" {
		base := s.NewStorageWithClients(s.NewUserStore(issuer), map[string]*s.Client{"web": s.WebClient("web", secret, callback)})
		return buildZitadel(t, issuer, failingOP{base, fail}, deps)
	}
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	check(t, err)
	ks, err := ax.NewRotatingKeySet(ax.SigningKey{ID: "key", Algorithm: ax.AlgRS256, Signer: priv})
	check(t, err)
	deps.KeySet = failingKeys{ks, fail}
	return build(t, engine, issuer, secret, deps)
}

func testOutages(t *testing.T, engine string) {
	const issuer = "https://op.example"
	secret := oauth2.GenerateVerifier()
	var down string
	var hit bool
	fail := func(name string) bool {
		if down != name {
			return false
		}
		hit = true
		return true
	}
	h := outageProvider(t, engine, issuer, secret, fail)
	protocolError := "temporarily_unavailable"
	if engine == "zitadel" {
		protocolError = "server_error"
	}

	// Drive the mounted HTTP routers synchronously. Never follow an error
	// redirect or log a response that could contain a credential.
	jar, _ := cookiejar.New(nil)
	call := func(fault string, r *http.Request) *httptest.ResponseRecorder {
		t.Helper()
		for _, c := range jar.Cookies(r.URL) {
			r.AddCookie(c)
		}
		down, hit = fault, false
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		down = ""
		w.Result().Request = r // Resolve relative redirects like http.Client.
		jar.SetCookies(r.URL, w.Result().Cookies())
		if fault != "" {
			if !hit {
				t.Errorf("%s: %s was not exercised", r.URL.Path, fault)
			}
			headers, _ := json.Marshal(w.Header())
			if strings.Contains(string(headers)+w.Body.String(), string(unavailable)) {
				t.Errorf("%s: %s leaked backend error", r.URL.Path, fault)
			}
			for _, field := range []string{"code", "access_token", "refresh_token", "id_token", "sub"} {
				if strings.Contains(w.Body.String(), `"`+field+`"`) {
					t.Errorf("%s: %s released %s", r.URL.Path, fault, field)
				}
			}
		}
		return w
	}
	get := func(target string) *http.Request { return httptest.NewRequest("GET", target, nil) }
	post := func(target string, v url.Values) *http.Request {
		r := httptest.NewRequest("POST", target, strings.NewReader(v.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", issuer)
		return r
	}
	var meta struct {
		Auth     string `json:"authorization_endpoint"`
		Token    string `json:"token_endpoint"`
		UserInfo string `json:"userinfo_endpoint"`
		JWKS     string `json:"jwks_uri"`
		Logout   string `json:"end_session_endpoint"`
		metadata
	}
	discovery := issuer + "/.well-known/openid-configuration"
	check(t, json.Unmarshal(call("", get(discovery)).Body.Bytes(), &meta))
	serverError := func(fault string, r *http.Request) {
		t.Helper()
		w := call(fault, r)
		want := 503
		if engine == "zitadel" && fault == "jwks" {
			want = 500
		}
		if target := r.URL.String(); target == meta.Token || target == meta.Inspect || target == meta.Revoke {
			wantError := "temporarily_unavailable"
			if target == meta.Token {
				wantError = protocolError
			}
			var body struct {
				Error string `json:"error"`
			}
			if json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Error != wantError {
				t.Errorf("%s: %s expected %s", r.URL.Path, fault, wantError)
			}
		}
		if w.Code != want || w.Header().Get("Location") != "" {
			t.Errorf("%s: %s returned HTTP %d, want HTTP %d without redirect", r.URL.Path, fault, w.Code, want)
		}
	}
	serverError("jwks", get(meta.JWKS))
	if engine == "fosite" {
		serverError("jwks", get(discovery))
	}
	serverError("login", get(meta.Logout))
	var logout ax.LogoutConfirmation
	check(t, json.Unmarshal(call("", get(meta.Logout)).Body.Bytes(), &logout))
	cancel := url.Values{"id": {logout.ID}, "csrf": {logout.CSRF}, "decision": {"cancel"}}
	serverError("login", post(meta.Logout, cancel))
	if w := call("", post(meta.Logout, cancel)); w.Code != 200 {
		t.Fatalf("logout confirmation lost: %d", w.Code)
	}
	if w := call("", get(meta.JWKS)); w.Code != 200 {
		t.Fatalf("JWKS recovery: %d", w.Code)
	}

	cfg := oauth2.Config{ClientID: "web", RedirectURL: callback, Scopes: []string{"openid", "profile"}, Endpoint: oauth2.Endpoint{AuthURL: meta.Auth}}
	state, verifier := oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
	authURL := cfg.AuthCodeURL(state, oauth2.SetAuthURLParam("nonce", oauth2.GenerateVerifier()), oauth2.S256ChallengeOption(verifier))
	interactionFaults := []string{"login", "status", "policy"}
	for _, fault := range interactionFaults {
		w := call(fault, get(authURL))
		loc, err := w.Result().Location()
		if err != nil || w.Code < 300 || w.Code >= 400 || loc.Scheme+"://"+loc.Host+loc.Path != callback || loc.Query().Get("state") != state ||
			loc.Query().Has("code") || loc.Query().Get("error") != protocolError {
			t.Errorf("authorize: %s returned HTTP %d without safe error callback", fault, w.Code)
		}
	}
	w := call("", get(authURL))
	approve := issuer + "/approve"
	if engine == "zitadel" {
		loc, err := w.Result().Location()
		check(t, err)
		approve = issuer + loc.Path
		w = call("", get(loc.String()))
	}
	var consent ax.Consent
	check(t, json.Unmarshal(w.Body.Bytes(), &consent))
	approval := url.Values{"id": {consent.ID}, "csrf": {consent.CSRF}}
	for _, fault := range interactionFaults {
		serverError(fault, post(approve, approval))
	}
	w = call("", post(approve, approval))
	loc, err := w.Result().Location()
	check(t, err)
	if engine == "zitadel" {
		for _, fault := range interactionFaults {
			serverError(fault, get(loc.String()))
		}
		w = call("", get(loc.String()))
		loc, err = w.Result().Location()
		check(t, err)
	}
	if loc.Query().Get("code") == "" || loc.Query().Get("state") != state {
		t.Fatal("missing valid callback")
	}
	code := loc.Query().Get("code")
	exchange := func() *http.Request {
		r := post(meta.Token, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {callback}, "code_verifier": {verifier}})
		r.SetBasicAuth("web", secret)
		return r
	}
	denied := exchange()
	denied.SetBasicAuth("web", "wrong")
	if w := call("", denied); w.Code != 401 || !strings.Contains(w.Body.String(), "invalid_client") {
		t.Fatalf("client rejection: %d", w.Code)
	}
	for _, fault := range []string{"client", "status", "policy", "sign"} {
		serverError(fault, exchange())
	}
	w = call("", exchange())
	var token struct {
		Access string `json:"access_token"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &token) != nil || token.Access == "" {
		t.Fatalf("exchange after recovery: %d", w.Code)
	}
	for _, fault := range []string{"status", "policy", "profile", ""} {
		r := get(meta.UserInfo)
		r.Header.Set("Authorization", "Bearer "+token.Access)
		if fault == "" {
			if call("", r).Code != 200 {
				t.Fatal("UserInfo recovery failed")
			}
		} else {
			serverError(fault, r)
		}
	}
	form := url.Values{"token": {token.Access}}
	for _, fault := range []string{"resource", "status", "policy"} {
		r := post(meta.Inspect, form)
		r.SetBasicAuth("rs", "resource-test")
		serverError(fault, r)
	}
	r := post(meta.Revoke, form)
	r.SetBasicAuth("web", secret)
	serverError("client", r)
	r = post(meta.Inspect, form)
	r.SetBasicAuth("rs", "resource-test")
	if w := call("", r); w.Code != 200 || !strings.Contains(w.Body.String(), `"active":true`) {
		t.Fatal("token lost after failed revocation")
	}
}
