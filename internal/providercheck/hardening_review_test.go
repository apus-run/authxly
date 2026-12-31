package providercheck_test

// Adversarial hardening and review regression tests absorbed into authxly:
//   - perOriginJar cookie isolation across distinct local TLS origins
//   - no credentialed CORS on protocol endpoints
//   - request hardening (NUL bytes, oversized query 414, method enforcement, query param rejection on /token)
//   - consent approval bound to displayed session (session switch rejects stale approval)
//   - RFC 7009 revocation ignores wrong token_type_hint
//   - dependency outages do not leak internal error details or burn refresh tokens
//   - GrantIssued observer panic does not break authorization code issuance
//   - RFC 8252 §8.6 native public clients never silently bypass user consent

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	ax "github.com/apus-run/authxly"
	f "github.com/apus-run/authxly/contrib/fosite"
	"github.com/apus-run/authxly/storage/kv"
	"github.com/apus-run/authxly/storage/memory"
)

// perOriginJar isolates cookies by scheme + host:port so local test servers
// running on distinct loopback ports do not leak cookies across ports.
type perOriginJar struct {
	mu   sync.Mutex
	jars map[string]*cookiejar.Jar
}

func newPerOriginJar() *perOriginJar {
	return &perOriginJar{jars: make(map[string]*cookiejar.Jar)}
}

func (p *perOriginJar) jarFor(u *url.URL) *cookiejar.Jar {
	key := u.Scheme + "://" + u.Host
	p.mu.Lock()
	defer p.mu.Unlock()
	j, ok := p.jars[key]
	if !ok {
		j, _ = cookiejar.New(nil)
		p.jars[key] = j
	}
	return j
}

func (p *perOriginJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	p.jarFor(u).SetCookies(u, cookies)
}

func (p *perOriginJar) Cookies(u *url.URL) []*http.Cookie {
	return p.jarFor(u).Cookies(u)
}

type hardeningEnv struct {
	t            *testing.T
	srv          *httptest.Server
	issuer       string
	secret       string
	resSecret    string
	sessions     *testSessionBox
	policyFail   atomic.Bool
	statusFail   atomic.Bool
	grantPanics  atomic.Bool
	grantsIssued atomic.Int64
	store        kv.Source
}

const leakSentinel = "SECRET-INTERNAL db-password=hunter2"

var (
	nativeLoopbackBase = (&url.URL{Scheme: "http", Host: "127.0.0.1", Path: "/cb"}).String()
	nativeLoopbackPort = (&url.URL{Scheme: "http", Host: "127.0.0.1:49152", Path: "/cb"}).String()
	crossOriginHeader  = (&url.URL{Scheme: "https", Host: "rp.example.org"}).String()
)

func newHardeningEnv(t *testing.T, withConsents bool) *hardeningEnv {
	t.Helper()
	e := &hardeningEnv{
		t:         t,
		secret:    oauth2.GenerateVerifier(),
		resSecret: oauth2.GenerateVerifier(),
		sessions:  newTestSessionBox("h_op"),
		store:     memory.New(),
	}
	srv := httptest.NewUnstartedServer(nil)
	e.issuer = "https://" + srv.Listener.Addr().String()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	check(t, err)

	deps := setup{
		Config: ax.Config{
			Store: kv.Namespace(e.store, e.issuer),
			Status: ax.StatusFunc(func(ctx context.Context, ref ax.SessionRef, sub ax.SubjectID) (bool, error) {
				if e.statusFail.Load() {
					return false, errors.New(leakSentinel)
				}
				return e.sessions.Active(ctx, ref, sub)
			}),
			Policy: ax.PolicyFunc(func(ctx context.Context, a ax.Access) (bool, error) {
				if e.policyFail.Load() {
					return false, errors.New(leakSentinel)
				}
				return true, nil
			}),
			Tokens: ax.Tokens{
				ResourceAuth: func(_ context.Context, id, sec string) (string, error) {
					if id == "res-api" && sec == e.resSecret {
						return "api", nil
					}
					return "", ax.ErrDenied
				},
				Refresh: &ax.RefreshConfig{
					OnlineTTL:  time.Hour,
					OfflineTTL: 24 * time.Hour,
				},
			},
		},
		HTTP: f.Config{Browser: ax.Browser{
			Login: e.sessions,
			GrantIssued: func(_ context.Context, _ ax.GrantID, _ ax.Access) {
				e.grantsIssued.Add(1)
				if e.grantPanics.Load() {
					panic("observer boom")
				}
			},
			UI: testUI(nil),
		}},
	}
	if withConsents {
		ledger := newAdmin(t, deps.Store, e.issuer)
		deps.Consents = ledger.Consents()
	}

	deps.Clients = staticClients(t, []ax.StaticClient{
		{
			Secret: e.secret,
			Client: ax.Client{
				Revision:     "v1",
				Enabled:      true,
				GrantTypes:   []ax.GrantType{ax.GrantTypeAuthorizationCode, ax.GrantTypeRefreshToken},
				Audiences:    []string{"api"},
				ID:           "web",
				RedirectURIs: []string{callback},

				Scopes: []string{"openid", "profile", "offline_access"},
			},
		},
		{Client: ax.Client{
			Revision:     "v1",
			Enabled:      true,
			GrantTypes:   []ax.GrantType{ax.GrantTypeAuthorizationCode, ax.GrantTypeRefreshToken},
			Audiences:    []string{"api"},
			ID:           "cli",
			RedirectURIs: []string{nativeLoopbackBase},
			Public:       true,
			Scopes:       []string{"openid", "profile"},
		}},
	})
	deps.Audience = "api"
	deps.Keys = signingKeys(t, x509.MarshalPKCS1PrivateKey(key))
	deps.HTTP.Secret = oauth2.GenerateVerifier()
	op, err := f.New(deps.authority(t, e.issuer), deps.HTTP)
	check(t, err)
	srv.Config.Handler = op
	srv.StartTLS()
	t.Cleanup(srv.Close)
	e.srv = srv
	return e
}

func (e *hardeningEnv) browser() *http.Client {
	c := e.srv.Client()
	return &http.Client{
		Jar:           newPerOriginJar(),
		Transport:     c.Transport,
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (e *hardeningEnv) login(b *http.Client, sub string) {
	u, _ := url.Parse(e.issuer)
	val, _ := e.sessions.create(sub)
	b.Jar.SetCookies(u, []*http.Cookie{{Name: "h_op", Value: val, Path: "/", Secure: true}})
}

func (e *hardeningEnv) authURL(clientID, redirectURI string, scopes ...string) (authURL, verifier, state string) {
	verifier = oauth2.GenerateVerifier()
	state = oauth2.GenerateVerifier()
	nonce := oauth2.GenerateVerifier()
	cfg := oauth2.Config{
		ClientID:    clientID,
		RedirectURL: redirectURI,
		Endpoint:    oauth2.Endpoint{AuthURL: e.issuer + "/authorize", TokenURL: e.issuer + "/token"},
		Scopes:      scopes,
	}
	return cfg.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), verifier, state
}

func (e *hardeningEnv) postForm(path, user, pass string, form url.Values) (int, string) {
	req, err := http.NewRequest(http.MethodPost, e.issuer+path, strings.NewReader(form.Encode()))
	check(e.t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	res, err := e.srv.Client().Do(req)
	check(e.t, err)
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return res.StatusCode, string(body)
}

func TestHardeningNoCredentialedCORS(t *testing.T) {
	e := newHardeningEnv(t, false)
	for _, path := range []string{"/token", "/userinfo", "/authorize", "/introspect", "/revoke"} {
		req, err := http.NewRequest(http.MethodOptions, e.issuer+path, nil)
		check(t, err)
		req.Header.Set("Origin", crossOriginHeader)
		req.Header.Set("Access-Control-Request-Method", "POST")
		res, err := e.srv.Client().Do(req)
		check(t, err)
		res.Body.Close()
		if res.Header.Get("Access-Control-Allow-Credentials") == "true" {
			t.Errorf("%s allows credentialed cross-origin requests", path)
		}
	}
}

func TestHardeningRequestValidation(t *testing.T) {
	e := newHardeningEnv(t, false)
	b := e.browser()
	e.login(b, "alice")

	u, _, _ := e.authURL("web", callback, "openid")
	getStatus := func(raw string) int {
		res, err := b.Get(raw)
		check(t, err)
		res.Body.Close()
		return res.StatusCode
	}

	// NUL byte in state must be rejected with 400.
	if s := getStatus(strings.Replace(u, "state=", "state=%00", 1)); s != http.StatusBadRequest {
		t.Fatalf("NUL in state: status=%d, want 400", s)
	}
	// Oversized query string (>8192 bytes) must be rejected with 414.
	if s := getStatus(u + "&x=" + strings.Repeat("a", 10_000)); s != http.StatusRequestURITooLong {
		t.Fatalf("oversized query: status=%d, want 414", s)
	}
	// Trailing slash on /token/ must 404.
	if s := getStatus(e.issuer + "/token/"); s != http.StatusNotFound {
		t.Fatalf("GET /token/: status=%d, want 404", s)
	}
	// GET on POST-only token endpoints must 405.
	for _, path := range []string{"/token?grant_type=authorization_code&code=x", "/introspect?token=x", "/revoke?token=x"} {
		if s := getStatus(e.issuer + path); s != http.StatusMethodNotAllowed {
			t.Fatalf("GET %s: status=%d, want 405", path, s)
		}
	}
	// Query parameters on POST /token must be rejected with 400 invalid_request.
	status, body := e.postForm("/token?code=x", "web", e.secret, url.Values{"grant_type": {"authorization_code"}})
	if status != http.StatusBadRequest || !strings.Contains(body, `"invalid_request"`) {
		t.Fatalf("POST /token?code=x: status=%d body=%s", status, body)
	}
	// Reject oversized bodies and ambiguous grant types before dispatch.
	for _, form := range []url.Values{
		{"grant_type": {"refresh_token", "authorization_code"}},
		{"grant_type": {strings.Repeat("a", 16<<10)}},
	} {
		status, body := e.postForm("/token", "web", e.secret, form)
		if status != http.StatusBadRequest || !strings.Contains(body, `"invalid_request"`) {
			t.Fatalf("malformed token form: status=%d body=%s", status, body)
		}
	}
	// Unsupported grant types must return 400 unsupported_grant_type.
	for _, grant := range []string{"client_credentials", "urn:ietf:params:oauth:grant-type:device_code", "urn:ietf:params:oauth:grant-type:token-exchange"} {
		status, body := e.postForm("/token", "web", e.secret, url.Values{"grant_type": {grant}})
		if status != http.StatusBadRequest || !strings.Contains(body, `"unsupported_grant_type"`) {
			t.Fatalf("grant %q: status=%d body=%s", grant, status, body)
		}
	}
}

func TestReviewApprovalTiedToDisplayedSession(t *testing.T) {
	e := newHardeningEnv(t, false)
	b := e.browser()
	e.login(b, "alice")

	u, _, _ := e.authURL("web", callback, "openid")
	res, err := b.Get(u)
	check(t, err)
	res = follow(t, b, res)
	var consent ax.FormPrompt
	check(t, json.NewDecoder(res.Body).Decode(&consent))
	res.Body.Close()

	// Another tab in the same browser switches session to bob.
	e.login(b, "bob")

	// Submitting alice's consent form under bob's session must be rejected with 403 and create no grant.
	req, err := http.NewRequest(http.MethodPost, e.issuer+"/choose", strings.NewReader(url.Values{
		"id": {string(consent.ID)}, "csrf": {consent.CSRF}, "scope": consent.Scopes,
	}.Encode()))
	check(t, err)
	req.Header.Set("Origin", e.issuer)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res2, err := b.Do(req)
	check(t, err)
	res2.Body.Close()
	if res2.StatusCode != http.StatusForbidden {
		t.Fatalf("stale consent after session switch: status=%d, want 403", res2.StatusCode)
	}
	if e.grantsIssued.Load() != 0 {
		t.Fatalf("grantsIssued=%d, want 0", e.grantsIssued.Load())
	}
}

func TestReviewRevocationIgnoresWrongHintAndOutagesDoNotLeakOrBurnRefresh(t *testing.T) {
	e := newHardeningEnv(t, false)
	issue := func() (accessTok, refreshTok string) {
		b := e.browser()
		e.login(b, "alice")
		u, verifier, _ := e.authURL("web", callback, "openid", "offline_access")
		res, err := b.Get(u)
		check(t, err)
		res = follow(t, b, res)
		var consent ax.FormPrompt
		check(t, json.NewDecoder(res.Body).Decode(&consent))
		res.Body.Close()

		req, err := http.NewRequest(http.MethodPost, e.issuer+"/choose", strings.NewReader(url.Values{
			"id": {string(consent.ID)}, "csrf": {consent.CSRF}, "scope": consent.Scopes, "offline_access": {"approve"},
		}.Encode()))
		check(t, err)
		req.Header.Set("Origin", e.issuer)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		res2, err := b.Do(req)
		check(t, err)
		res2.Body.Close()
		loc, err := res2.Location()
		check(t, err)

		status, body := e.postForm("/token", "web", e.secret, url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {loc.Query().Get("code")},
			"redirect_uri":  {callback},
			"code_verifier": {verifier},
		})
		if status != http.StatusOK {
			t.Fatalf("exchange status=%d body=%s", status, body)
		}
		var out struct {
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
		}
		check(t, json.Unmarshal([]byte(body), &out))
		return out.AccessToken, out.RefreshToken
	}

	// 1. Dependency outages during refresh must return 503 without leaking sentinel or burning the refresh token.
	_, refreshTok := issue()
	for name, flag := range map[string]*atomic.Bool{"policy": &e.policyFail, "status": &e.statusFail} {
		flag.Store(true)
		status, body := e.postForm("/token", "web", e.secret, url.Values{
			"grant_type":    {"refresh_token"},
			"refresh_token": {refreshTok},
		})
		flag.Store(false)
		if status != http.StatusServiceUnavailable || strings.Contains(body, "SECRET") || strings.Contains(body, "hunter2") {
			t.Fatalf("%s outage: status=%d body=%s", name, status, body)
		}
	}
	// After recovery, the original refresh token must still succeed.
	status, body := e.postForm("/token", "web", e.secret, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshTok},
	})
	if status != http.StatusOK {
		t.Fatalf("refresh token burned by dependency outage: status=%d body=%s", status, body)
	}

	// 2. RFC 7009: revoking a refresh token with wrong token_type_hint=access_token must still revoke it.
	for _, hint := range []string{"access_token", "refresh_token", ""} {
		_, rt := issue()
		form := url.Values{"token": {rt}}
		if hint != "" {
			form.Set("token_type_hint", hint)
		}
		status, body := e.postForm("/revoke", "web", e.secret, form)
		if status != http.StatusOK {
			t.Fatalf("revoke hint=%q: status=%d body=%s", hint, status, body)
		}
		status, _ = e.postForm("/token", "web", e.secret, url.Values{
			"grant_type":    {"refresh_token"},
			"refresh_token": {rt},
		})
		if status != http.StatusBadRequest {
			t.Fatalf("refresh token survived revocation with hint=%q: status=%d", hint, status)
		}
	}
}

func TestReviewGrantIssuedPanicIsolated(t *testing.T) {
	e := newHardeningEnv(t, false)
	e.grantPanics.Store(true)
	b := e.browser()
	e.login(b, "alice")

	u, _, _ := e.authURL("web", callback, "openid")
	res, err := b.Get(u)
	check(t, err)
	res = follow(t, b, res)
	var consent ax.FormPrompt
	check(t, json.NewDecoder(res.Body).Decode(&consent))
	res.Body.Close()

	req, err := http.NewRequest(http.MethodPost, e.issuer+"/choose", strings.NewReader(url.Values{
		"id": {string(consent.ID)}, "csrf": {consent.CSRF}, "scope": consent.Scopes,
	}.Encode()))
	check(t, err)
	req.Header.Set("Origin", e.issuer)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res2, err := b.Do(req)
	check(t, err)
	res2.Body.Close()
	if res2.StatusCode != http.StatusFound && res2.StatusCode != http.StatusSeeOther {
		t.Fatalf("panicking GrantIssued broke code issuance: status=%d", res2.StatusCode)
	}
	loc, err := res2.Location()
	check(t, err)
	if loc.Query().Get("code") == "" {
		t.Fatalf("missing authorization code after recovered GrantIssued panic: %s", loc)
	}
}

func TestReviewNativePublicClientNeverSilentConsents(t *testing.T) {
	e := newHardeningEnv(t, true)
	b := e.browser()
	e.login(b, "alice")

	// First authorization for native loopback public client on ephemeral port.
	u1, _, _ := e.authURL("cli", nativeLoopbackPort, "openid", "profile")
	res1, err := b.Get(u1)
	check(t, err)
	res1 = follow(t, b, res1)
	var consent1 ax.FormPrompt
	check(t, json.NewDecoder(res1.Body).Decode(&consent1))
	res1.Body.Close()
	if consent1.ID == "" {
		t.Fatal("expected interactive consent on first native client request")
	}
	req, err := http.NewRequest(http.MethodPost, e.issuer+"/choose", strings.NewReader(url.Values{
		"id": {string(consent1.ID)}, "csrf": {consent1.CSRF}, "scope": consent1.Scopes, "remember": {"true"},
	}.Encode()))
	check(t, err)
	req.Header.Set("Origin", e.issuer)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res2, err := b.Do(req)
	check(t, err)
	res2.Body.Close()

	// Second authorization for the same native public client MUST still prompt (RFC 8252 §8.6).
	u2, _, _ := e.authURL("cli", nativeLoopbackPort, "openid", "profile")
	res3, err := b.Get(u2)
	check(t, err)
	res3 = follow(t, b, res3)
	var consent2 ax.FormPrompt
	check(t, json.NewDecoder(res3.Body).Decode(&consent2))
	res3.Body.Close()
	if res3.StatusCode != http.StatusOK || consent2.ID == "" {
		t.Fatalf("native public client silently bypassed consent (RFC 8252 §8.6): status=%d loc=%s", res3.StatusCode, res3.Header.Get("Location"))
	}
}

func TestOfflineConsentSelection(t *testing.T) {
	e := newHardeningEnv(t, true)
	b := e.browser()
	e.login(b, "alice")
	u, verifier, _ := e.authURL("web", callback, "openid", "profile", "offline_access")
	res, err := b.Get(u)
	check(t, err)
	res = follow(t, b, res)
	var p ax.FormPrompt
	check(t, json.NewDecoder(res.Body).Decode(&p))
	res.Body.Close()
	approve := func(scopes []string, offline bool) *http.Response {
		form := url.Values{"id": {string(p.ID)}, "csrf": {p.CSRF}, "scope": scopes}
		if offline {
			form.Set("offline_access", "approve")
		}
		r, err := http.NewRequest("POST", e.issuer+"/choose", strings.NewReader(form.Encode()))
		check(t, err)
		r.Header.Set("Origin", e.issuer)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := b.Do(r)
		check(t, err)
		resp.Body.Close()
		return resp
	}
	only := []string{"openid"}
	if approve(p.Scopes, false).StatusCode != 403 || approve(only, true).StatusCode != 403 {
		t.Fatal("offline selection and separate consent must agree")
	}
	dest, err := approve(only, false).Location()
	check(t, err)
	status, body := e.postForm("/token", "web", e.secret, url.Values{"grant_type": {"authorization_code"}, "code": {dest.Query().Get("code")}, "code_verifier": {verifier}, "redirect_uri": {callback}})
	var tok struct {
		Refresh string `json:"refresh_token"`
		Scope   string
	}
	check(t, json.Unmarshal([]byte(body), &tok))
	if status != 200 || tok.Scope != "openid" || tok.Refresh == "" {
		t.Fatalf("online grant status=%d scope=%q", status, tok.Scope)
	}
	for _, scope := range []string{"profile", "offline_access"} {
		status, body = e.postForm("/token", "web", e.secret, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok.Refresh}, "scope": {scope}})
		if status != 400 || !strings.Contains(body, "invalid_scope") {
			t.Errorf("refresh escalation to %s: %d", scope, status)
		}
	}
}
