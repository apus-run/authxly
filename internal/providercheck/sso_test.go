package providercheck_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	n "github.com/apus-run/authnly/core"
	ax "github.com/apus-run/authxly"
	f "github.com/apus-run/authxly/contrib/fosite"
	z "github.com/apus-run/authxly/contrib/zitadel"
	"github.com/apus-run/authxly/storage/memory"
	"github.com/coreos/go-oidc/v3/oidc"
	s "github.com/zitadel/oidc/v3/example/server/storage"
	"github.com/zitadel/oidc/v3/pkg/op"
	"golang.org/x/oauth2"
)

type ssoMetadata struct {
	EndSession string `json:"end_session_endpoint"`
}

func TestSSOM14(t *testing.T) {
	for _, engine := range []string{"fosite", "zitadel"} {
		t.Run(engine, func(t *testing.T) {
			runSSOM14(t, engine)
		})
	}
}

func runSSOM14(t *testing.T, engine string) {
	logoutCallback := strings.Replace(callback, "/callback", "/post-logout", 1)
	h := makeHost()
	store := ax.Namespace(memory.New(), "sso-"+engine)
	admin := ax.Ledger{Store: store}

	// Register ClientView for web and sign before issuing grants so LogoutRedirectURIs are active.
	_, err := admin.SaveClient(t.Context(), ax.ClientView{
		ID:                 "web",
		Enabled:            true,
		RedirectURIs:       []string{callback},
		LogoutRedirectURIs: []string{logoutCallback},
		Scopes:             []string{"openid", "profile"},
		Audiences:          []string{"api"},
	})
	check(t, err)
	_, err = admin.SaveClient(t.Context(), ax.ClientView{
		ID:                 "sign",
		Enabled:            true,
		RedirectURIs:       []string{callback},
		LogoutRedirectURIs: []string{logoutCallback},
		Scopes:             []string{"openid", "profile"},
		Audiences:          []string{"api"},
	})
	check(t, err)

	var (
		loginCalls     atomic.Int64
		consentCalls   atomic.Int64
		endFailNext    atomic.Bool
		endedRefs      sync.Map
		reauthByRef    sync.Map
		tokenBySession sync.Map
	)

	issueSession := func() (n.TokenValue, string) {
		tok := h.issue()
		info, err := h.manager.GetTokenState(t.Context(), tok)
		check(t, err)
		var md struct{ Ref string }
		check(t, json.Unmarshal(info.Metadata, &md))
		tokenBySession.Store(md.Ref, tok)
		return tok, md.Ref
	}

	loginWrapper := ax.CurrentFunc(func(r *http.Request) (ax.Identity, error) {
		id, err := h.login.Current(r)
		if err != nil {
			return ax.Identity{}, err
		}
		if v, ok := reauthByRef.Load(id.SessionRef); ok {
			fresh := v.(ax.Identity)
			id.ReauthenticatedFor, id.AuthTime = fresh.ReauthenticatedFor, fresh.AuthTime
		}
		return id, nil
	})

	endSession := func(ctx context.Context, ref string) error {
		if endFailNext.CompareAndSwap(true, false) {
			return errors.New("host session timeout")
		}
		endedRefs.Store(ref, true)
		if raw, ok := tokenBySession.Load(ref); ok {
			return h.manager.Logout(ctx, raw.(n.TokenValue))
		}
		return nil
	}

	deps := ax.Dependencies{
		Store:  store,
		Login:  loginWrapper,
		Status: h,
		Policy: h.policy,
		Consent: func(w http.ResponseWriter, _ *http.Request, v ax.Consent) {
			consentCalls.Add(1)
			_ = json.NewEncoder(w).Encode(v)
		},
		BeginLogin: func(w http.ResponseWriter, _ *http.Request, req ax.LoginRequest) {
			loginCalls.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(req)
		},
		EndSession: endSession,
		Logout: func(w http.ResponseWriter, _ *http.Request, v ax.LogoutConfirmation) {
			_ = json.NewEncoder(w).Encode(v)
		},
	}

	srv := httptest.NewUnstartedServer(nil)
	issuer := "https://" + srv.Listener.Addr().String()
	secret := oauth2.GenerateVerifier()

	var handler http.Handler
	if engine == "zitadel" {
		base := s.NewStorageWithClients(s.NewUserStore(issuer), map[string]*s.Client{
			"web":  s.WebClient("web", secret, callback),
			"sign": s.WebClient("sign", "b-"+secret, callback),
		})
		zStore, err := z.NewStorage(base, deps, "api")
		check(t, err)
		cfg := &op.Config{CodeMethodS256: true, CryptoKeyId: "test"}
		_, _ = rand.Read(cfg.CryptoKey[:])
		p, err := op.NewProvider(cfg, zStore, op.StaticIssuer(issuer))
		check(t, err)
		l := op.NewIssuerInterceptor(p.IssuerFromRequest).HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				id := r.URL.Query().Get("authRequestID")
				if lr, needLogin, err := zStore.InspectLogin(r.Context(), id); err == nil && needLogin {
					deps.BeginLogin(w, r, lr)
					return
				}
				v, err := zStore.Inspect(r.Context(), id)
				if err != nil {
					http.Error(w, "login", http.StatusUnauthorized)
					return
				}
				w.Header().Set("Cache-Control", "no-store")
				deps.Consent(w, r, v)
				return
			}
			if r.Method == http.MethodPost && r.Header.Get("Origin") == issuer && r.PostFormValue("action") == "resume" {
				id := r.PostFormValue("id")
				if err := zStore.CompleteLogin(r.Context(), id); err != nil {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				v, err := zStore.Inspect(r.Context(), id)
				if err != nil {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				w.Header().Set("Cache-Control", "no-store")
				deps.Consent(w, r, v)
				return
			}
			if r.Method != http.MethodPost || r.Header.Get("Origin") != issuer || zStore.Confirm(r.Context(), r.PostFormValue("id"), r.PostFormValue("csrf")) != nil {
				http.Error(w, "login", http.StatusForbidden)
				return
			}
			http.Redirect(w, r, op.AuthCallbackURL(p)(r.Context(), r.PostFormValue("id")), http.StatusFound)
		})
		zh, err := z.New(p, http.StripPrefix("/login", l))
		check(t, err)
		handler = zStore.Browser(zh)
	} else {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		check(t, err)
		fh, err := f.New(f.Config{
			Issuer:   issuer,
			Audience: "api",
			Key:      x509.MarshalPKCS1PrivateKey(k),
			Secret:   oauth2.GenerateVerifier(),
			Clients: []f.Client{
				{ID: "web", Redirect: callback, Secret: secret, Scopes: []string{"openid", "profile"}},
				{ID: "sign", Redirect: callback, Secret: "b-" + secret, Scopes: []string{"openid", "profile"}},
			},
		}, deps)
		check(t, err)
		handler = fh
	}

	srv.Config.Handler = handler
	srv.StartTLS()
	t.Cleanup(srv.Close)

	newBrowser := func() *http.Client {
		// Server.Client returns the same pointer. Share its TLS transport,
		// but give each simulated browser its own cookie jar.
		cl := *srv.Client()
		cl.Jar, _ = cookiejar.New(nil)
		cl.Timeout = 5 * time.Second
		cl.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		return &cl
	}
	originURL, _ := url.Parse(issuer)
	setOPCookie := func(cl *http.Client, tok n.TokenValue) {
		cl.Jar.SetCookies(originURL, []*http.Cookie{{Name: "op", Value: string(tok), Path: "/", Secure: true}})
	}

	b1 := newBrowser()
	ctx := oidc.ClientContext(t.Context(), b1)
	provider, err := oidc.NewProvider(ctx, issuer)
	check(t, err)
	var meta ssoMetadata
	check(t, provider.Claims(&meta))
	if meta.EndSession == "" {
		t.Fatal("expected end_session_endpoint in discovery")
	}

	cfgFor := func(clientID string) oauth2.Config {
		pw := secret
		if clientID == "sign" {
			pw = "b-" + secret
		}
		cfg := oauth2.Config{
			ClientID:     clientID,
			ClientSecret: pw,
			Endpoint:     provider.Endpoint(),
			RedirectURL:  callback,
			Scopes:       []string{"openid", "profile"},
		}
		cfg.Endpoint.AuthStyle = oauth2.AuthStyleInHeader
		return cfg
	}

	// --- A06: prompt=none while unauthenticated ---
	{
		cfg := cfgFor("web")
		state, nonce, verifier := oauth2.GenerateVerifier(), oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
		u := cfg.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier), oauth2.SetAuthURLParam("prompt", "none"))
		res, err := b1.Get(u)
		check(t, err)
		res.Body.Close()
		loc, err := res.Location()
		check(t, err)
		if res.StatusCode != http.StatusSeeOther && res.StatusCode != http.StatusFound {
			t.Fatalf("prompt=none unauth status=%d", res.StatusCode)
		}
		if loc.Query().Get("error") != "login_required" || loc.Query().Get("state") != state {
			t.Fatalf("prompt=none unauth loc=%s", loc)
		}
		if loginCalls.Load() != 0 || consentCalls.Load() != 0 {
			t.Fatalf("prompt=none must not show UI: login=%d consent=%d", loginCalls.Load(), consentCalls.Load())
		}
	}

	// --- A06: invalid prompt ---
	{
		cfg := cfgFor("web")
		state, nonce, verifier := oauth2.GenerateVerifier(), oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
		u := cfg.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier), oauth2.SetAuthURLParam("prompt", "unknown"))
		res, err := b1.Get(u)
		check(t, err)
		res.Body.Close()
		loc, err := res.Location()
		check(t, err)
		if loc.Query().Get("error") != "invalid_request" {
			t.Fatalf("invalid prompt loc=%s", loc)
		}
	}

	// Helpers to drive authorize -> optional login -> consent -> exchange.
	startAuth := func(cl *http.Client, clientID string, opts ...oauth2.AuthCodeOption) (cfg oauth2.Config, state, nonce, verifier string, res *http.Response, loginPath string) {
		cfg = cfgFor(clientID)
		state, nonce, verifier = oauth2.GenerateVerifier(), oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
		all := append([]oauth2.AuthCodeOption{oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)}, opts...)
		res, err := cl.Get(cfg.AuthCodeURL(state, all...))
		check(t, err)
		if engine == "zitadel" {
			loc, err := res.Location()
			check(t, err)
			res.Body.Close()
			loginPath = loc.Path
			res, err = cl.Get(loc.String())
			check(t, err)
		}
		return cfg, state, nonce, verifier, res, loginPath
	}

	resumeLogin := func(cl *http.Client, interactionID, loginPath string) *http.Response {
		if engine == "fosite" {
			res, err := cl.Get(issuer + "/authorize/resume?id=" + url.QueryEscape(interactionID))
			check(t, err)
			return res
		}
		req, err := http.NewRequest(http.MethodPost, issuer+loginPath, strings.NewReader(url.Values{"action": {"resume"}, "id": {interactionID}}.Encode()))
		check(t, err)
		req.Header.Set("Origin", issuer)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		res, err := cl.Do(req)
		check(t, err)
		return res
	}

	approveAndExchange := func(cl *http.Client, cfg oauth2.Config, state, nonce, verifier, loginPath string, consent ax.Consent) (*oauth2.Token, string) {
		t.Helper()
		endpoint := issuer + "/approve"
		if engine == "zitadel" {
			endpoint = issuer + loginPath
		}
		req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(url.Values{"id": {consent.ID}, "csrf": {consent.CSRF}}.Encode()))
		check(t, err)
		req.Header.Set("Origin", issuer)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		res, err := cl.Do(req)
		check(t, err)
		res.Body.Close()
		loc, err := res.Location()
		if err != nil {
			t.Fatalf("approval returned %d: %v", res.StatusCode, err)
		}
		if engine == "zitadel" {
			res2, err := cl.Get(loc.String())
			check(t, err)
			res2.Body.Close()
			loc, err = res2.Location()
			check(t, err)
		}
		if loc.Query().Get("state") != state || loc.Query().Get("code") == "" {
			t.Fatalf("unexpected callback: %s", loc)
		}
		tok, err := cfg.Exchange(oidc.ClientContext(t.Context(), cl), loc.Query().Get("code"), oauth2.VerifierOption(verifier))
		check(t, err)
		rawID, _ := tok.Extra("id_token").(string)
		idTok, err := provider.Verifier(&oidc.Config{ClientID: cfg.ClientID}).Verify(oidc.ClientContext(t.Context(), cl), rawID)
		check(t, err)
		if idTok.Nonce != nonce || idTok.Subject != "alice" {
			t.Fatalf("bad id token claims: sub=%s", idTok.Subject)
		}
		ui, err := provider.UserInfo(oidc.ClientContext(t.Context(), cl), oauth2.StaticTokenSource(tok))
		check(t, err)
		if ui.Subject != "alice" {
			t.Fatalf("bad userinfo sub=%s", ui.Subject)
		}
		return tok, rawID
	}

	// --- A03: RP A (web) triggers login once, then RP B (sign) reuses central OP session ---
	cfgA, stateA, nonceA, verA, resA, lpA := startAuth(b1, "web")
	if resA.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 BeginLogin, got %d", resA.StatusCode)
	}
	var lrA ax.LoginRequest
	check(t, json.NewDecoder(resA.Body).Decode(&lrA))
	resA.Body.Close()
	if lrA.InteractionID == "" || lrA.ClientID != "web" {
		t.Fatalf("bad LoginRequest: %+v", lrA)
	}

	sess1, ref1 := issueSession()
	setOPCookie(b1, sess1)

	resConsentA := resumeLogin(b1, lrA.InteractionID, lpA)
	var consentA ax.Consent
	check(t, json.NewDecoder(resConsentA.Body).Decode(&consentA))
	resConsentA.Body.Close()

	// A25: Another browser without __Host-ax_bind cannot approve consentA.
	otherBrowser := newBrowser()
	setOPCookie(otherBrowser, sess1)
	{
		endpoint := issuer + "/approve"
		if engine == "zitadel" {
			endpoint = issuer + lpA
		}
		req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(url.Values{"id": {consentA.ID}, "csrf": {consentA.CSRF}}.Encode()))
		check(t, err)
		req.Header.Set("Origin", issuer)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		badRes, err := otherBrowser.Do(req)
		check(t, err)
		badRes.Body.Close()
		if badRes.StatusCode != http.StatusForbidden && badRes.StatusCode != http.StatusUnauthorized {
			t.Fatalf("A25 expected rejection without browser cookie, got %d", badRes.StatusCode)
		}
	}

	tokA, idTokA := approveAndExchange(b1, cfgA, stateA, nonceA, verA, lpA, consentA)

	// Visit RP B (sign) in same browser -> no second login!
	beforeLogin := loginCalls.Load()
	cfgB, stateB, nonceB, verB, resB, lpB := startAuth(b1, "sign")
	if loginCalls.Load() != beforeLogin {
		t.Fatalf("A03 expected SSO without re-login, loginCalls went from %d to %d", beforeLogin, loginCalls.Load())
	}
	var consentB ax.Consent
	check(t, json.NewDecoder(resB.Body).Decode(&consentB))
	resB.Body.Close()
	tokB, _ := approveAndExchange(b1, cfgB, stateB, nonceB, verB, lpB, consentB)

	// --- A06: prompt=none while authenticated -> consent_required ---
	{
		cfg := cfgFor("web")
		state, nonce, verifier := oauth2.GenerateVerifier(), oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
		u := cfg.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier), oauth2.SetAuthURLParam("prompt", "none"))
		res, err := b1.Get(u)
		check(t, err)
		res.Body.Close()
		loc, err := res.Location()
		check(t, err)
		if loc.Query().Get("error") != "consent_required" || loc.Query().Get("state") != state {
			t.Fatalf("prompt=none auth loc=%s", loc)
		}
	}

	// --- A04: Concurrent multi-tab interactions in same browser ---
	{
		cfg1, s1, n1, v1, r1, lp1 := startAuth(b1, "web")
		var c1 ax.Consent
		check(t, json.NewDecoder(r1.Body).Decode(&c1))
		r1.Body.Close()

		cfg2, s2, n2, v2, r2, lp2 := startAuth(b1, "sign")
		var c2 ax.Consent
		check(t, json.NewDecoder(r2.Body).Decode(&c2))
		r2.Body.Close()

		// Approve Tab 2 first, then Tab 1.
		_, _ = approveAndExchange(b1, cfg2, s2, n2, v2, lp2, c2)
		_, _ = approveAndExchange(b1, cfg1, s1, n1, v1, lp1, c1)
	}

	// --- A05: Forced reauthentication (prompt=login) ---
	{
		cfgR, sR, nR, vR, rR, lpR := startAuth(b1, "web", oauth2.SetAuthURLParam("prompt", "login"))
		if rR.StatusCode != http.StatusUnauthorized {
			t.Fatalf("A05 expected 401 for prompt=login, got %d", rR.StatusCode)
		}
		var lr ax.LoginRequest
		check(t, json.NewDecoder(rR.Body).Decode(&lr))
		rR.Body.Close()
		if !lr.Force {
			t.Fatalf("A05 expected Force=true")
		}
		// Resume with old session (not reauthenticated for this interaction) must fail.
		badResume := resumeLogin(b1, lr.InteractionID, lpR)
		badResume.Body.Close()
		if badResume.StatusCode != http.StatusUnauthorized {
			t.Fatalf("A05 expected 401 when resuming without reauth, got %d", badResume.StatusCode)
		}
		// Mark session as freshly reauthenticated for this interaction.
		reauthByRef.Store(ref1, ax.Identity{ReauthenticatedFor: lr.InteractionID, AuthTime: time.Now().UTC()})
		okResume := resumeLogin(b1, lr.InteractionID, lpR)
		var cR ax.Consent
		check(t, json.NewDecoder(okResume.Body).Decode(&cR))
		okResume.Body.Close()
		_, _ = approveAndExchange(b1, cfgR, sR, nR, vR, lpR, cR)
		reauthByRef.Delete(ref1)
	}

	// --- A17: Second device session stays alive when device 1 logs out ---
	b2 := newBrowser()
	sess2, ref2 := issueSession()
	setOPCookie(b2, sess2)
	cfgD2, sD2, nD2, vD2, rD2, lpD2 := startAuth(b2, "web")
	var cD2 ax.Consent
	check(t, json.NewDecoder(rD2.Body).Decode(&cD2))
	rD2.Body.Close()
	tokD2, idTokD2 := approveAndExchange(b2, cfgD2, sD2, nD2, vD2, lpD2, cD2)

	// Device 1 GET /logout -> cancel -> tokens still valid.
	logoutURL := meta.EndSession + "?" + url.Values{
		"id_token_hint":            {idTokA},
		"post_logout_redirect_uri": {logoutCallback},
		"state":                    {"bye-1"},
	}.Encode()
	getLogout := func(cl *http.Client, target string) ax.LogoutConfirmation {
		res, err := cl.Get(target)
		check(t, err)
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("GET /logout status=%d", res.StatusCode)
		}
		var lc ax.LogoutConfirmation
		check(t, json.NewDecoder(res.Body).Decode(&lc))
		return lc
	}
	postLogout := func(cl *http.Client, id, csrf, decision string) *http.Response {
		req, err := http.NewRequest(http.MethodPost, meta.EndSession, strings.NewReader(url.Values{
			"id": {id}, "csrf": {csrf}, "decision": {decision},
		}.Encode()))
		check(t, err)
		req.Header.Set("Origin", issuer)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		res, err := cl.Do(req)
		check(t, err)
		return res
	}

	lcCancel := getLogout(b1, logoutURL)
	if lcCancel.PostLogoutRedirectURI != logoutCallback || lcCancel.State != "bye-1" {
		t.Fatalf("unexpected logout confirmation: %+v", lcCancel)
	}
	resCancel := postLogout(b1, lcCancel.ID, lcCancel.CSRF, "cancel")
	resCancel.Body.Close()
	if resCancel.StatusCode != http.StatusOK {
		t.Fatalf("cancel logout status=%d", resCancel.StatusCode)
	}
	if _, err := provider.UserInfo(ctx, oauth2.StaticTokenSource(tokA)); err != nil {
		t.Fatalf("cancel logout must not revoke tokA: %v", err)
	}

	// Device 1 GET /logout -> confirm -> 303 to logoutCallback?state=bye-1; tokA & tokB revoked; tokD2 intact.
	lcConfirm := getLogout(b1, logoutURL)
	resConfirm := postLogout(b1, lcConfirm.ID, lcConfirm.CSRF, "confirm")
	resConfirm.Body.Close()
	loc, err := resConfirm.Location()
	check(t, err)
	if resConfirm.StatusCode != http.StatusSeeOther || loc.String() != logoutCallback+"?state=bye-1" {
		t.Fatalf("confirm logout status=%d loc=%s", resConfirm.StatusCode, loc)
	}
	if _, err := provider.UserInfo(ctx, oauth2.StaticTokenSource(tokA)); err == nil {
		t.Fatal("A17 tokA still valid after logout")
	}
	if _, err := provider.UserInfo(ctx, oauth2.StaticTokenSource(tokB)); err == nil {
		t.Fatal("A17 tokB still valid after logout")
	}
	if _, ok := endedRefs.Load(ref1); !ok {
		t.Fatal("A17 EndSession not called for ref1")
	}
	if _, err := provider.UserInfo(oidc.ClientContext(t.Context(), b2), oauth2.StaticTokenSource(tokD2)); err != nil {
		t.Fatalf("A17 other device token must stay valid: %v", err)
	}

	// --- A18: EndSession timeout preserves revocation barrier & pending record; retry spares new session ---
	endFailNext.Store(true)
	logoutURL2 := meta.EndSession + "?" + url.Values{"id_token_hint": {idTokD2}}.Encode()
	lc2 := getLogout(b2, logoutURL2)
	resFail := postLogout(b2, lc2.ID, lc2.CSRF, "confirm")
	resFail.Body.Close()
	if resFail.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("A18 expected 503 on EndSession timeout, got %d", resFail.StatusCode)
	}
	if _, err := provider.UserInfo(oidc.ClientContext(t.Context(), b2), oauth2.StaticTokenSource(tokD2)); err == nil {
		t.Fatal("A18 tokD2 must be revoked even when EndSession fails")
	}
	pending, err := admin.LogoutPending(t.Context(), ref2)
	check(t, err)
	if !pending {
		t.Fatal("A18 expected LogoutPending=true for ref2")
	}

	// User starts a brand-new session (ref3) and gets a token.
	b3 := newBrowser()
	sess3, ref3 := issueSession()
	setOPCookie(b3, sess3)
	cfgD3, sD3, nD3, vD3, rD3, lpD3 := startAuth(b3, "web")
	var cD3 ax.Consent
	check(t, json.NewDecoder(rD3.Body).Decode(&cD3))
	rD3.Body.Close()
	tokD3, _ := approveAndExchange(b3, cfgD3, sD3, nD3, vD3, lpD3, cD3)

	// Retry EndSession for ref2 -> clears pending and must NOT touch ref3.
	check(t, admin.RetryEndSession(t.Context(), ref2, endSession))
	pending, err = admin.LogoutPending(t.Context(), ref2)
	check(t, err)
	if pending {
		t.Fatal("A18 expected LogoutPending=false after retry")
	}
	if _, ok := endedRefs.Load(ref3); ok {
		t.Fatal("A18 retry must not terminate new session ref3")
	}
	if _, err := provider.UserInfo(oidc.ClientContext(t.Context(), b3), oauth2.StaticTokenSource(tokD3)); err != nil {
		t.Fatalf("A18 new session token must remain valid: %v", err)
	}
}
