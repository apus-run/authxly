package providercheck_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	n "github.com/apus-run/authnly/core"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	ax "github.com/apus-run/authxly"
	f "github.com/apus-run/authxly/contrib/fosite"
	"github.com/apus-run/authxly/storage/kv"
	"github.com/apus-run/authxly/storage/memory"
)

type p1DiscoveryMeta struct {
	GrantTypes               []string `json:"grant_types_supported"`
	TokenAuthMethods         []string `json:"token_endpoint_auth_methods_supported"`
	RevocationAuthMethods    []string `json:"revocation_endpoint_auth_methods_supported"`
	IntrospectionEndpoint    string   `json:"introspection_endpoint"`
	RevocationEndpoint       string   `json:"revocation_endpoint"`
	EndSessionEndpoint       string   `json:"end_session_endpoint"`
	BackChannelSupported     bool     `json:"backchannel_logout_supported"`
	BackChannelSessionSupprt bool     `json:"backchannel_logout_session_supported"`
}

func TestP1M2FositeEndToEnd(t *testing.T) {
	h := makeHost()
	store := kv.Namespace(memory.New(), "p1-m2-fosite")
	var tokenBySession sync.Map
	issueSession := func() (n.TokenValue, string) {
		tok := h.issue()
		info, err := h.manager.GetTokenState(t.Context(), tok)
		check(t, err)
		var md struct{ Ref string }
		check(t, json.Unmarshal(info.Metadata, &md))
		tokenBySession.Store(md.Ref, tok)
		return tok, md.Ref
	}

	// RP Back-Channel Logout receiver (HTTPS TLS).
	var (
		bclMu     sync.Mutex
		bclTokens []string
	)
	rpBCL := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/current-logout" {
			t.Errorf("unexpected logout target %q", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if err := r.ParseForm(); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		tok := r.PostForm.Get("logout_token")
		if tok == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		bclMu.Lock()
		bclTokens = append(bclTokens, tok)
		bclMu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(rpBCL.Close)

	srv := httptest.NewUnstartedServer(nil)
	issuer := "https://" + srv.Listener.Addr().String()
	admin := newAdmin(t, store, issuer)

	webSecret := oauth2.GenerateVerifier()
	svcSecret := oauth2.GenerateVerifier()
	resSecret := oauth2.GenerateVerifier()
	spaCallback := strings.Replace(callback, "/callback", "/spa-callback", 1)
	bclURI := rpBCL.URL + "/backchannel-logout"

	var consentCalls atomic.Int64
	deps := setup{
		Config: ax.Config{
			Store: store,
			Claims: ax.ReadProfile(func(context.Context, string, string, []string) (ax.Profile, error) {
				return ax.Profile{Name: "Alice"}, nil
			}),
			Status: h,
			Policy: ax.DecisionFunc(func(ctx context.Context, a ax.Access) (ax.Decision, error) {
				if a.ClientID == "spa" && a.Subject == "alice" && a.Audience == "api" {
					return ax.Decision{Scopes: a.Scopes}, nil
				}
				return h.policy.Decide(ctx, a)
			}),
			Consents: admin.Consents(),
			Tokens: ax.Tokens{
				Refresh: &ax.RefreshConfig{OnlineTTL: 45 * time.Second, OfflineTTL: 24 * time.Hour},
				AllowService: func(_ context.Context, svc ax.ServiceIdentity) (bool, error) {
					return svc.ClientID == "svc" && svc.Audience == "api", nil
				},
				ResourceAuth: func(_ context.Context, id, secret string) (string, error) {
					if id == "res" && secret == resSecret {
						return "api", nil
					}
					return "", ax.ErrDenied
				},
			},
		},
		HTTP: f.Config{Browser: ax.Browser{
			Login: h.login,
			UI: testUI(func(w http.ResponseWriter, _ *http.Request, v ax.FormPrompt) {
				consentCalls.Add(1)
				_ = json.NewEncoder(w).Encode(v)
			}),
			EndSession: func(ctx context.Context, ref ax.SessionRef) error {
				if raw, ok := tokenBySession.Load(string(ref)); ok {
					return h.manager.Logout(ctx, raw.(n.TokenValue))
				}
				return nil
			},
			Logout: func(w http.ResponseWriter, _ *http.Request, v ax.LogoutConfirmation) {
				_ = json.NewEncoder(w).Encode(v)
			},
		}},
	}

	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	check(t, err)
	// Only the host directory contains these registrations.
	directory := newAdmin(t, memory.New())
	logoutURI := callback + "/signed-out"
	for _, client := range []ax.Client{
		{
			ID:                   "web",
			Enabled:              true,
			GrantTypes:           []ax.GrantType{ax.GrantTypeAuthorizationCode, ax.GrantTypeRefreshToken},
			Audiences:            []string{"api"},
			RedirectURIs:         []string{callback},
			LogoutRedirectURIs:   []string{logoutURI},
			BackChannelLogoutURI: bclURI,
			Scopes:               []string{"openid", "profile", "offline_access"},
		},
		{
			ID:         "svc",
			Enabled:    true,
			GrantTypes: []ax.GrantType{ax.GrantTypeClientCredentials},
			Audiences:  []string{"api"},
			Scopes:     []string{"case.read", "openid"},
		},
		{
			ID:           "spa",
			Enabled:      true,
			GrantTypes:   []ax.GrantType{ax.GrantTypeAuthorizationCode},
			Audiences:    []string{"api"},
			Public:       true,
			RedirectURIs: []string{spaCallback},
			Scopes:       []string{"openid", "profile"},
		},
	} {
		_, err := directory.SaveClient(t.Context(), client)
		check(t, err)
	}
	registerSecret(t, directory, "web", webSecret)
	registerSecret(t, directory, "svc", svcSecret)
	registry := &hostRegistry{ClientRegistry: directory.Clients()}
	deps.Clients = registry
	deps.Keys = signingKeys(t, x509.MarshalPKCS1PrivateKey(privKey))
	deps.HTTP.Secret = oauth2.GenerateVerifier()
	deps.HTTP.BackChannelLogout = true
	a := deps.authority(t, issuer)
	fp, err := f.New(a, deps.HTTP)
	check(t, err)
	notify, err := f.NewLogoutNotifier(a, deps.HTTP, rpBCL.Client())
	check(t, err)

	srv.Config.Handler = fp
	srv.StartTLS()
	t.Cleanup(srv.Close)

	browser := srv.Client()
	browser.Jar, _ = cookiejar.New(nil)
	browser.Timeout = 5 * time.Second
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	originURL, _ := url.Parse(issuer)

	sessTok, sessRef := issueSession()
	browser.Jar.SetCookies(originURL, []*http.Cookie{{Name: "op", Value: string(sessTok), Path: "/", Secure: true}})

	ctx := oidc.ClientContext(t.Context(), browser)
	provider, err := oidc.NewProvider(ctx, issuer)
	check(t, err)

	// --- Discovery checks across M2.1, M2.2, M2.3, M2.5 ---
	var meta p1DiscoveryMeta
	check(t, provider.Claims(&meta))
	for _, gt := range []string{"authorization_code", "refresh_token", "client_credentials"} {
		if !slices.Contains(meta.GrantTypes, gt) {
			t.Fatalf("discovery missing grant_type %q: %v", gt, meta.GrantTypes)
		}
	}
	if !slices.Contains(meta.TokenAuthMethods, "none") || !slices.Contains(meta.RevocationAuthMethods, "none") {
		t.Fatalf("discovery missing public client auth method none: token=%v revoke=%v", meta.TokenAuthMethods, meta.RevocationAuthMethods)
	}
	if !meta.BackChannelSupported || !meta.BackChannelSessionSupprt {
		t.Fatalf("discovery missing backchannel logout flags: %+v", meta)
	}

	// --- M2.1: client_credentials grant + introspect + reject identity scope ---
	{
		postToken := func(id, sec string, form url.Values) (*http.Response, []byte) {
			req, err := http.NewRequest(http.MethodPost, provider.Endpoint().TokenURL, strings.NewReader(form.Encode()))
			check(t, err)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if id != "" {
				req.SetBasicAuth(id, sec)
			}
			res, err := browser.Do(req)
			check(t, err)
			body, err := io.ReadAll(res.Body)
			res.Body.Close()
			check(t, err)
			return res, body
		}

		// Reject identity scope openid on client_credentials.
		res, _ := postToken("svc", svcSecret, url.Values{"grant_type": {"client_credentials"}, "scope": {"openid"}})
		if res.StatusCode != http.StatusBadRequest {
			t.Fatalf("M2.1 expected 400 for openid on client_credentials, got %d", res.StatusCode)
		}

		// Issue valid service token for case.read.
		res, body := postToken("svc", svcSecret, url.Values{"grant_type": {"client_credentials"}, "scope": {"case.read"}})
		if res.StatusCode != http.StatusOK {
			t.Fatalf("M2.1 client_credentials failed: %d %s", res.StatusCode, body)
		}
		var tokResp struct {
			AccessToken string `json:"access_token"`
			Scope       string `json:"scope"`
		}
		check(t, json.Unmarshal(body, &tokResp))
		if tokResp.AccessToken == "" || tokResp.Scope != "case.read" {
			t.Fatalf("M2.1 unexpected token response: %+v", tokResp)
		}

		// Introspect returns active=true with client_id=svc and empty sub.
		ireq, err := http.NewRequest(http.MethodPost, meta.IntrospectionEndpoint, strings.NewReader(url.Values{"token": {tokResp.AccessToken}}.Encode()))
		check(t, err)
		ireq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		ireq.SetBasicAuth("res", resSecret)
		ires, err := browser.Do(ireq)
		check(t, err)
		var intro map[string]any
		check(t, json.NewDecoder(ires.Body).Decode(&intro))
		ires.Body.Close()
		if intro["active"] != true || intro["client_id"] != "svc" {
			t.Fatalf("M2.1 introspect mismatch: %+v", intro)
		}
		if _, hasSub := intro["sub"]; hasSub {
			t.Fatalf("M2.1 service token must not expose sub: %+v", intro)
		}
	}

	// --- M2.3: Public client PKCE S256 flow + secret-less /revoke ---
	{
		spaCfg := oauth2.Config{
			ClientID:    "spa",
			Endpoint:    provider.Endpoint(),
			RedirectURL: spaCallback,
			Scopes:      []string{"openid", "profile"},
		}
		state, nonce, verifier := oauth2.GenerateVerifier(), oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
		res, err := browser.Get(spaCfg.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)))
		check(t, err)
		res = follow(t, browser, res)
		var consent ax.FormPrompt
		check(t, json.NewDecoder(res.Body).Decode(&consent))
		res.Body.Close()

		appReq, err := http.NewRequest(http.MethodPost, issuer+"/choose", strings.NewReader(url.Values{"id": {string(consent.ID)}, "csrf": {consent.CSRF}, "scope": consent.Scopes, "remember": {"false"}}.Encode()))
		check(t, err)
		appReq.Header.Set("Origin", issuer)
		appReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		appRes, err := browser.Do(appReq)
		check(t, err)
		appRes.Body.Close()
		loc, err := appRes.Location()
		check(t, err)

		// Redeem code with client_id in form and NO Authorization header.
		form := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {loc.Query().Get("code")},
			"redirect_uri":  {spaCallback},
			"code_verifier": {verifier},
			"client_id":     {"spa"},
		}
		treq, err := http.NewRequest(http.MethodPost, provider.Endpoint().TokenURL, strings.NewReader(form.Encode()))
		check(t, err)
		treq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		tres, err := browser.Do(treq)
		check(t, err)
		var tjson struct {
			RefreshToken string `json:"refresh_token"`
			AccessToken  string `json:"access_token"`
		}
		check(t, json.NewDecoder(tres.Body).Decode(&tjson))
		tres.Body.Close()
		if tres.StatusCode != http.StatusOK || tjson.AccessToken == "" || tjson.RefreshToken != "" {
			t.Fatalf("M2.3 public token exchange failed: status=%d", tres.StatusCode)
		}

		// Secret-less revocation via form client_id.
		rreq, err := http.NewRequest(http.MethodPost, meta.RevocationEndpoint, strings.NewReader(url.Values{"token": {tjson.AccessToken}, "client_id": {"spa"}}.Encode()))
		check(t, err)
		rreq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rres, err := browser.Do(rreq)
		check(t, err)
		rres.Body.Close()
		if rres.StatusCode != http.StatusOK {
			t.Fatalf("M2.3 public revoke failed: status=%d", rres.StatusCode)
		}
	}

	// --- M2.2 + M2.4 + M2.5: Web client consent -> remembered silent consent -> refresh rotation/reuse -> Back-Channel Logout ---
	webCfg := oauth2.Config{
		ClientID:     "web",
		ClientSecret: webSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  callback,
		Scopes:       []string{"openid", "profile"},
	}
	webCfg.Endpoint.AuthStyle = oauth2.AuthStyleInHeader

	// Step 1: First consent (default remember=true) -> issues ID Token with sid + refresh_token.
	state1, nonce1, ver1 := oauth2.GenerateVerifier(), oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
	res1, err := browser.Get(webCfg.AuthCodeURL(state1, oidc.Nonce(nonce1), oauth2.S256ChallengeOption(ver1)))
	check(t, err)
	res1 = follow(t, browser, res1)
	var consent1 ax.FormPrompt
	check(t, json.NewDecoder(res1.Body).Decode(&consent1))
	res1.Body.Close()

	app1, err := http.NewRequest(http.MethodPost, issuer+"/choose", strings.NewReader(url.Values{"id": {string(consent1.ID)}, "csrf": {consent1.CSRF}, "scope": consent1.Scopes, "remember": {"true"}}.Encode()))
	check(t, err)
	app1.Header.Set("Origin", issuer)
	app1.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	app1Res, err := browser.Do(app1)
	check(t, err)
	app1Res.Body.Close()
	loc1, err := app1Res.Location()
	check(t, err)
	tok1, err := webCfg.Exchange(ctx, loc1.Query().Get("code"), oauth2.VerifierOption(ver1))
	check(t, err)
	if ttl := time.Until(tok1.Expiry); ttl <= 0 || ttl > 45*time.Second {
		t.Fatalf("unexpected initial access lifetime %v", ttl)
	}
	rawID1, _ := tok1.Extra("id_token").(string)
	idTok1, err := provider.Verifier(&oidc.Config{ClientID: "web"}).Verify(ctx, rawID1)
	check(t, err)
	var idClaims struct {
		SID string `json:"sid"`
	}
	check(t, idTok1.Claims(&idClaims))
	wantSID := ax.SessionID(issuer, "web", sessRef)
	if idClaims.SID != wantSID {
		t.Fatalf("M2.5 ID Token sid = %q, want %q", idClaims.SID, wantSID)
	}

	// Step 2 (M2.4): Second authorize with prompt=none succeeds silently without showing consent UI.
	beforeConsents := consentCalls.Load()
	state2, nonce2, ver2 := oauth2.GenerateVerifier(), oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
	res2, err := browser.Get(webCfg.AuthCodeURL(state2, oidc.Nonce(nonce2), oauth2.S256ChallengeOption(ver2), oauth2.SetAuthURLParam("prompt", "none")))
	check(t, err)
	res2.Body.Close()
	loc2, err := res2.Location()
	check(t, err)
	if loc2.Query().Get("code") == "" || loc2.Query().Get("state") != state2 || consentCalls.Load() != beforeConsents {
		t.Fatalf("M2.4 prompt=none silent consent failed: loc=%s consents=%d->%d", loc2, beforeConsents, consentCalls.Load())
	}

	// Step 3 (M2.2): Rotate refresh_token, then reuse old refresh_token to revoke entire family.
	// A compatible change in an external directory with a stable epoch
	// must preserve existing access and refresh, including reuse detection.
	updated, err := directory.Client(ctx, "web")
	check(t, err)
	updated.Audiences = append(updated.Audiences, "reports")
	_, err = directory.SaveClient(ctx, updated)
	check(t, err)
	if tok1.RefreshToken == "" {
		t.Fatal("M2.2 expected refresh_token")
	}
	rotate := func(rt string) (*http.Response, map[string]any) {
		req, err := http.NewRequest(http.MethodPost, provider.Endpoint().TokenURL, strings.NewReader(url.Values{
			"grant_type":    {"refresh_token"},
			"refresh_token": {rt},
			"scope":         {"openid"},
		}.Encode()))
		check(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("web", webSecret)
		res, err := browser.Do(req)
		check(t, err)
		var out map[string]any
		_ = json.NewDecoder(res.Body).Decode(&out)
		res.Body.Close()
		return res, out
	}
	rotRes, rotBody := rotate(tok1.RefreshToken)
	if rotRes.StatusCode != http.StatusOK || rotBody["refresh_token"] == "" {
		t.Fatalf("M2.2 rotation failed: status=%d body=%+v", rotRes.StatusCode, rotBody)
	}
	if ttl, ok := rotBody["expires_in"].(float64); !ok || ttl <= 0 || ttl > 45 {
		t.Fatalf("unexpected rotated access lifetime %v", ttl)
	}
	newRT := rotBody["refresh_token"].(string)
	if rotBody["scope"] != "openid" {
		t.Fatal("wrong refreshed scope")
	}
	for token, wantName := range map[string]string{tok1.AccessToken: "Alice", rotBody["access_token"].(string): ""} {
		ui, err := provider.UserInfo(ctx, oauth2.StaticTokenSource(&oauth2.Token{AccessToken: token}))
		check(t, err)
		var claims struct {
			Name string `json:"name"`
		}
		check(t, ui.Claims(&claims))
		if ui.Subject != "alice" || claims.Name != wantName {
			t.Fatal("UserInfo ignored the access token scope")
		}
	}
	// Reuse old refresh token -> rejected & family revoked.
	reuseRes, _ := rotate(tok1.RefreshToken)
	if reuseRes.StatusCode != http.StatusBadRequest {
		t.Fatalf("M2.2 expected 400 on refresh reuse, got %d", reuseRes.StatusCode)
	}
	// Newly rotated refresh token must also be revoked now.
	afterReuseRes, _ := rotate(newRT)
	if afterReuseRes.StatusCode != http.StatusBadRequest {
		t.Fatalf("M2.2 expected 400 after family revocation, got %d", afterReuseRes.StatusCode)
	}

	// Step 4 (M2.5): Confirm central logout -> deliver via the tenant worker -> verify RS256 logout+jwt.
	getL, err := browser.Get(meta.EndSessionEndpoint + "?" + url.Values{"id_token_hint": {rawID1}, "post_logout_redirect_uri": {logoutURI}}.Encode())
	check(t, err)
	var lc ax.LogoutConfirmation
	check(t, json.NewDecoder(getL.Body).Decode(&lc))
	getL.Body.Close()

	postL, err := http.NewRequest(http.MethodPost, meta.EndSessionEndpoint, strings.NewReader(url.Values{
		"id": {lc.ID}, "csrf": {lc.CSRF}, "decision": {"confirm"},
	}.Encode()))
	check(t, err)
	postL.Header.Set("Origin", issuer)
	postL.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postLRes, err := browser.Do(postL)
	check(t, err)
	postLRes.Body.Close()
	if postLRes.StatusCode != http.StatusSeeOther || postLRes.Header.Get("Location") != logoutURI {
		t.Fatalf("M2.5 confirm logout status=%d", postLRes.StatusCode)
	}

	registry.down.Store(true)
	tenant, err := ax.NewAdmin(issuer, store)
	check(t, err)
	worker, err := tenant.Worker(ax.WorkerConfig{BatchSize: 10, NotifyLogout: notify})
	check(t, err)
	failed, err := admin.DeliverLogoutJobs(t.Context(), 10, notify)
	check(t, err)
	if failed.Failed != 2 || failed.Delivered != 0 || failed.Skipped != 0 {
		t.Fatalf("registry outage lost jobs: %+v", failed)
	}
	registry.down.Store(false)
	registry.invalid.Store(true)
	failed, err = admin.DeliverLogoutJobs(t.Context(), 10, notify)
	check(t, err)
	if failed.Failed != 2 || failed.Delivered != 0 || failed.Skipped != 0 {
		t.Fatalf("invalid directory response lost jobs: %+v", failed)
	}
	registry.invalid.Store(false)
	web, err := directory.Client(t.Context(), "web")
	check(t, err)
	web.BackChannelLogoutURI = rpBCL.URL + "/current-logout"
	_, err = directory.SaveClient(t.Context(), web)
	check(t, err)
	report, err := worker.RunOnce(t.Context())
	rep := report.Notifications
	check(t, err)
	if rep.Delivered != 1 || rep.Skipped != 1 || rep.Failed != 0 {
		t.Fatalf("M2.5 DeliverLogoutJobs report=%+v", rep)
	}

	bclMu.Lock()
	received := slices.Clone(bclTokens)
	bclMu.Unlock()
	if len(received) != 1 {
		t.Fatalf("M2.5 expected 1 back-channel logout token, got %d", len(received))
	}
	verifyRS256LogoutToken(t, received[0], &privKey.PublicKey, issuer, "web", "alice", wantSID)
}

func verifyRS256LogoutToken(t *testing.T, rawJWT string, pub *rsa.PublicKey, issuer, clientID, subject, wantSID string) {
	t.Helper()
	parts := strings.Split(rawJWT, ".")
	if len(parts) != 3 {
		t.Fatalf("invalid compact JWS: %q", rawJWT)
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	check(t, err)
	var hdr struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		Kid string `json:"kid"`
	}
	check(t, json.Unmarshal(hdrBytes, &hdr))
	if hdr.Alg != "RS256" || hdr.Typ != "logout+jwt" || hdr.Kid == "" {
		t.Fatalf("unexpected logout_token header: %+v", hdr)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	check(t, err)
	h := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sigBytes); err != nil {
		t.Fatalf("logout_token RS256 signature verification failed: %v", err)
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	check(t, err)
	var claims ax.BackChannelLogoutClaims
	check(t, json.Unmarshal(payloadBytes, &claims))
	check(t, ax.ValidateLogoutTokenClaims(claims, issuer, clientID, time.Now(), 30*time.Second))
	if claims.Subject != subject || claims.SID != wantSID {
		t.Fatalf("logout_token claims mismatch: sub=%q sid=%q (want sub=%q sid=%q)", claims.Subject, claims.SID, subject, wantSID)
	}
}

func TestFositeDefaultGrants(t *testing.T) {
	host := makeHost()
	op := build(t, "fosite", "https://op.example", oauth2.GenerateVerifier(), setup{
		Config: ax.Config{Store: memory.New(), Status: host, Policy: host.policy},
		HTTP:   f.Config{Browser: ax.Browser{Login: host.login, UI: testUI(func(http.ResponseWriter, *http.Request, ax.FormPrompt) { t.Fatal("unexpected consent") })}},
	})
	w := httptest.NewRecorder()
	op.ServeHTTP(w, httptest.NewRequest("GET", "/.well-known/openid-configuration", nil))
	var meta p1DiscoveryMeta
	check(t, json.Unmarshal(w.Body.Bytes(), &meta))
	if !slices.Equal(meta.GrantTypes, []string{"authorization_code"}) {
		t.Fatalf("unexpected default grants: %v", meta.GrantTypes)
	}
	for _, grant := range []string{"refresh_token", "client_credentials", ax.GrantTypeDeviceCode, ax.GrantTypeTokenExchange, "unknown"} {
		form := url.Values{"grant_type": {grant}}
		r := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		op.ServeHTTP(w, r)
		var reply struct {
			Error string `json:"error"`
		}
		check(t, json.Unmarshal(w.Body.Bytes(), &reply))
		if w.Code != 400 || reply.Error != "unsupported_grant_type" || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: status %d, error %q", grant, w.Code, reply.Error)
		}
	}
}

type hostRegistry struct {
	ax.ClientRegistry
	down, invalid atomic.Bool
}

func (r *hostRegistry) Client(ctx context.Context, id ax.ClientID) (ax.Client, error) {
	if r.down.Load() {
		return ax.Client{}, unavailable
	}
	v, err := r.ClientRegistry.Client(ctx, id)
	if r.invalid.Load() {
		v.Revision = ""
	}
	return v, err
}
