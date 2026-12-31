package providercheck_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	ax "github.com/apus-run/authxly"
	f "github.com/apus-run/authxly/contrib/fosite"
	"github.com/apus-run/authxly/contrib/oidcclient"
	"github.com/apus-run/authxly/storage/kv"
	"github.com/apus-run/authxly/storage/memory"
)

type testSession struct {
	Subject  string
	Ref      string
	AuthTime time.Time
}

type testSessionBox struct {
	mu         sync.RWMutex
	cookieName string
	sessions   map[string]testSession
}

func newTestSessionBox(cookieName string) *testSessionBox {
	return &testSessionBox{cookieName: cookieName, sessions: make(map[string]testSession)}
}

func (b *testSessionBox) create(subject string) (cookieVal, ref string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	cookieVal = oauth2.GenerateVerifier()
	ref = "sess-" + oauth2.GenerateVerifier()[:12]
	b.sessions[cookieVal] = testSession{Subject: subject, Ref: ref, AuthTime: time.Now().UTC()}
	return cookieVal, ref
}

func (b *testSessionBox) Current(r *http.Request) (ax.Identity, error) {
	c, err := r.Cookie(b.cookieName)
	if err != nil || c.Value == "" {
		return ax.Identity{}, ax.ErrDenied
	}
	b.mu.RLock()
	s, ok := b.sessions[c.Value]
	b.mu.RUnlock()
	if !ok {
		return ax.Identity{}, ax.ErrDenied
	}
	return ax.Identity{Subject: ax.SubjectID(s.Subject), SessionRef: ax.SessionRef(s.Ref), AuthTime: s.AuthTime}, nil
}

func (b *testSessionBox) Active(_ context.Context, ref ax.SessionRef, sub ax.SubjectID) (bool, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, s := range b.sessions {
		if s.Ref == string(ref) && s.Subject == string(sub) {
			return true, nil
		}
	}
	return false, nil
}

// TestP2M3UpstreamOIDCFederation exercises real two-OP federation:
// Downstream RP -> Downstream OP (contrib/fosite) -> Upstream RP (contrib/oidcclient) -> Upstream OP (contrib/fosite).
// Verifies RP/OP isolation, BeginLogin -> Callback -> Current -> /choose,
// and strict (Issuer, Subject) linking without auto-merging accounts by email.
func TestP2M3UpstreamOIDCFederation(t *testing.T) {
	sharedStore := memory.New()

	// --- 1. Upstream OIDC Provider (contrib/fosite) ---
	upSessions := newTestSessionBox("up_op")
	upSrv := httptest.NewUnstartedServer(nil)
	upIssuer := "https://" + upSrv.Listener.Addr().String()
	upClientSecret := oauth2.GenerateVerifier()

	downSrv := httptest.NewUnstartedServer(nil)
	downIssuer := "https://" + downSrv.Listener.Addr().String()
	downUpstreamCallback := downIssuer + "/upstream/callback"

	upKey, err := rsa.GenerateKey(rand.Reader, 2048)
	check(t, err)
	emailVerified := true
	upOPDeps := setup{
		Config: ax.Config{
			Store: kv.Namespace(sharedStore, "upstream-op"),
			Claims: ax.ReadProfile(func(_ context.Context, sub, _ string, _ []string) (ax.Profile, error) {
				// Both upstream-alice and upstream-bob share the exact same verified email!
				return ax.Profile{
					Name:          "User " + sub,
					Email:         "alice@example.org",
					EmailVerified: &emailVerified,
				}, nil
			}),
			Status: upSessions,
			Policy: ax.PolicyFunc(func(_ context.Context, _ ax.Access) (bool, error) { return true, nil }),
		},
		HTTP: f.Config{Browser: ax.Browser{Login: upSessions, UI: testUI(nil)}},
	}
	upOPDeps.Clients = staticClients(t, []ax.StaticClient{{
		Secret: upClientSecret,
		Client: ax.Client{
			Revision:     "v1",
			Enabled:      true,
			GrantTypes:   []ax.GrantType{ax.GrantTypeAuthorizationCode},
			Audiences:    []string{"up-api"},
			ID:           "downstream-op",
			RedirectURIs: []string{downUpstreamCallback},

			Scopes: []string{"openid", "profile", "email"},
		},
	}})
	upOPDeps.Audience = "up-api"
	upOPDeps.Keys = signingKeys(t, x509.MarshalPKCS1PrivateKey(upKey))
	upOPDeps.HTTP.Secret = oauth2.GenerateVerifier()
	upOP, err := f.New(upOPDeps.authority(t, upIssuer), upOPDeps.HTTP)
	check(t, err)
	upSrv.Config.Handler = upOP
	upSrv.StartTLS()
	t.Cleanup(upSrv.Close)

	// --- 2. Upstream OIDC RP Client (contrib/oidcclient) + Explicit Account Linker ---
	linker := oidcclient.StoreLinker{Store: kv.Namespace(sharedStore, "downstream-op/links")}
	check(t, linker.Link(t.Context(), oidcclient.ExternalIdentity{
		Issuer:  upIssuer,
		Subject: "upstream-alice",
	}, "local-alice"))

	upClient, err := oidcclient.New(t.Context(), oidcclient.Config{
		Name:               "upstream-corp",
		Issuer:             upIssuer,
		ClientID:           "downstream-op",
		ClientSecret:       upClientSecret,
		RedirectURI:        downUpstreamCallback,
		FetchUserInfo:      true,
		RequireIssuerParam: true,
		Store:              kv.Namespace(sharedStore, "downstream-op/upstream-rp"),
		HTTPClient:         upSrv.Client(),
	})
	check(t, err)

	// --- 3. Downstream OIDC Provider (contrib/fosite) wired to upClient.BeginLogin() ---
	downSessions := newTestSessionBox("down_op")
	downKey, err := rsa.GenerateKey(rand.Reader, 2048)
	check(t, err)
	downWebSecret := oauth2.GenerateVerifier()
	downOPDeps := setup{
		Config: ax.Config{
			Store: kv.Namespace(sharedStore, "downstream-op/protocol"),
			Claims: ax.ReadProfile(func(_ context.Context, sub, _ string, _ []string) (ax.Profile, error) {
				return ax.Profile{Name: "Local " + sub}, nil
			}),
			Status: downSessions,
			Policy: ax.PolicyFunc(func(_ context.Context, a ax.Access) (bool, error) { return a.Subject == "local-alice", nil }),
		},
		HTTP: f.Config{Browser: ax.Browser{
			Login: downSessions,
			UI: testUI(func(w http.ResponseWriter, r *http.Request, p ax.FormPrompt) {
				if p.Kind != ax.PromptConsent {
					if _, err := r.Cookie("down_op"); err != nil {
						upClient.BeginLogin()(w, r, p)
						return
					}
				}
				_ = json.NewEncoder(w).Encode(p)
			}),
		}},
	}
	downOPDeps.Clients = staticClients(t, []ax.StaticClient{{
		Secret: downWebSecret,
		Client: ax.Client{
			Revision:     "v1",
			Enabled:      true,
			GrantTypes:   []ax.GrantType{ax.GrantTypeAuthorizationCode},
			Audiences:    []string{"down-api"},
			ID:           "web",
			RedirectURIs: []string{callback},

			Scopes: []string{"openid", "profile"},
		},
	}})
	downOPDeps.Audience = "down-api"
	downOPDeps.Keys = signingKeys(t, x509.MarshalPKCS1PrivateKey(downKey))
	downOPDeps.HTTP.Secret = oauth2.GenerateVerifier()
	downOP, err := f.New(downOPDeps.authority(t, downIssuer), downOPDeps.HTTP)
	check(t, err)

	downMux := http.NewServeMux()
	downMux.Handle("/upstream/callback", upClient.CallbackHandler(
		func(w http.ResponseWriter, r *http.Request, res oidcclient.CallbackResult) {
			localSub, found, err := linker.Lookup(r.Context(), res.Identity.External)
			if err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if !found {
				// Never auto-merge by email!
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte("unlinked"))
				return
			}
			cookieVal, _ := downSessions.create(localSub)
			http.SetCookie(w, &http.Cookie{
				Name:     "down_op",
				Value:    cookieVal,
				Path:     "/",
				Secure:   true,
				HttpOnly: true,
				SameSite: http.SameSiteLaxMode,
			})
			http.Redirect(w, r, downIssuer+"/choose?id="+url.QueryEscape(res.InteractionID), http.StatusSeeOther)
		},
		func(w http.ResponseWriter, _ *http.Request, err error) {
			http.Error(w, err.Error(), http.StatusBadRequest)
		},
	))
	downMux.Handle("/", downOP)

	downSrv.Config.Handler = downMux
	downSrv.StartTLS()
	t.Cleanup(downSrv.Close)

	// Shared browser HTTP client isolating cookies per origin (scheme://host:port)
	// so two local TLS OPs on 127.0.0.1:<portA> and 127.0.0.1:<portB> never share cookies.
	newBrowser := func() *http.Client {
		return &http.Client{
			Jar:     newPerOriginJar(),
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}

	downProvider, err := oidc.NewProvider(oidc.ClientContext(t.Context(), downSrv.Client()), downIssuer)
	check(t, err)
	rpCfg := oauth2.Config{
		ClientID:     "web",
		ClientSecret: downWebSecret,
		Endpoint:     downProvider.Endpoint(),
		RedirectURL:  callback,
		Scopes:       []string{"openid", "profile"},
	}
	rpCfg.Endpoint.AuthStyle = oauth2.AuthStyleInHeader

	// --- Scenario A: Linked upstream user (upstream-alice) completes full federated SSO ---
	{
		browser := newBrowser()
		upOrigin, _ := url.Parse(upIssuer)
		upCookie, _ := upSessions.create("upstream-alice")
		browser.Jar.SetCookies(upOrigin, []*http.Cookie{{Name: "up_op", Value: upCookie, Path: "/", Secure: true}})

		state, nonce, verifier := oauth2.GenerateVerifier(), oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
		// 1. Browser hits downstream /authorize without downstream session -> redirected to upstream /authorize.
		r1, err := browser.Get(rpCfg.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)))
		check(t, err)
		r1 = follow(t, browser, r1)
		r1.Body.Close()
		if r1.StatusCode != http.StatusSeeOther {
			t.Fatalf("step 1 status=%d, want 303 to upstream OP", r1.StatusCode)
		}
		upAuthURL := r1.Header.Get("Location")
		if !strings.HasPrefix(upAuthURL, upIssuer+"/authorize") {
			t.Fatalf("step 1 redirect=%q, want prefix %q", upAuthURL, upIssuer+"/authorize")
		}

		// 2. Browser follows to upstream /authorize -> upstream consent JSON.
		r2, err := browser.Get(upAuthURL)
		check(t, err)
		r2 = follow(t, browser, r2)
		var upConsent ax.FormPrompt
		check(t, json.NewDecoder(r2.Body).Decode(&upConsent))
		r2.Body.Close()

		// 3. User approves upstream consent -> 303 to downstream /upstream/callback.
		upApp, err := http.NewRequest(http.MethodPost, upIssuer+"/choose", strings.NewReader(url.Values{
			"id": {string(upConsent.ID)}, "csrf": {upConsent.CSRF}, "scope": upConsent.Scopes,
		}.Encode()))
		check(t, err)
		upApp.Header.Set("Origin", upIssuer)
		upApp.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r3, err := browser.Do(upApp)
		check(t, err)
		r3.Body.Close()
		cbURL := r3.Header.Get("Location")
		if !strings.HasPrefix(cbURL, downUpstreamCallback) {
			t.Fatalf("step 3 redirect=%q, want prefix %q", cbURL, downUpstreamCallback)
		}

		// 4. Browser hits downstream /upstream/callback -> verifies upstream ID Token + UserInfo,
		// links (upIssuer, upstream-alice) -> local-alice, sets down_op cookie, redirects to /choose.
		r4, err := browser.Get(cbURL)
		check(t, err)
		r4.Body.Close()
		if r4.StatusCode != http.StatusSeeOther {
			t.Fatalf("step 4 callback status=%d, want 303 to /choose", r4.StatusCode)
		}
		resumeURL := r4.Header.Get("Location")
		if !strings.HasPrefix(resumeURL, downIssuer+"/choose") {
			t.Fatalf("step 4 redirect=%q, want /choose", resumeURL)
		}

		// 5. Browser follows /choose -> downstream consent JSON for local-alice.
		r5, err := browser.Get(resumeURL)
		check(t, err)
		var login ax.FormPrompt
		check(t, json.NewDecoder(r5.Body).Decode(&login))
		r5.Body.Close()
		r5 = resume(t, browser, downIssuer, login, "/choose")
		var downConsent ax.FormPrompt
		check(t, json.NewDecoder(r5.Body).Decode(&downConsent))
		r5.Body.Close()
		if downConsent.Subject != "local-alice" {
			t.Fatalf("downstream consent subject = %q, want local-alice", downConsent.Subject)
		}

		// 6. User approves downstream consent -> 303 to RP callback with code.
		downApp, err := http.NewRequest(http.MethodPost, downIssuer+"/choose", strings.NewReader(url.Values{
			"id": {string(downConsent.ID)}, "csrf": {downConsent.CSRF}, "scope": downConsent.Scopes,
		}.Encode()))
		check(t, err)
		downApp.Header.Set("Origin", downIssuer)
		downApp.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r6, err := browser.Do(downApp)
		check(t, err)
		r6.Body.Close()
		rpLoc, err := r6.Location()
		check(t, err)
		if rpLoc.Query().Get("state") != state || rpLoc.Query().Get("iss") != downIssuer {
			t.Fatalf("RP callback mismatch: %s", rpLoc)
		}

		// 7. RP exchanges code at downstream OP and verifies local-alice ID Token & UserInfo.
		downCtx := oidc.ClientContext(t.Context(), downSrv.Client())
		tok, err := rpCfg.Exchange(downCtx, rpLoc.Query().Get("code"), oauth2.VerifierOption(verifier))
		check(t, err)
		rawID, _ := tok.Extra("id_token").(string)
		idTok, err := downProvider.Verifier(&oidc.Config{ClientID: "web"}).Verify(downCtx, rawID)
		check(t, err)
		if idTok.Subject != "local-alice" || idTok.Nonce != nonce {
			t.Fatalf("downstream id_token mismatch: sub=%q nonce=%q", idTok.Subject, idTok.Nonce)
		}
		ui, err := downProvider.UserInfo(downCtx, oauth2.StaticTokenSource(tok))
		check(t, err)
		if ui.Subject != "local-alice" {
			t.Fatalf("downstream userinfo sub = %q, want local-alice", ui.Subject)
		}
	}

	// --- Scenario B: Unlinked upstream user (upstream-bob) with SAME verified email MUST NOT auto-merge ---
	{
		browser := newBrowser()
		upOrigin, _ := url.Parse(upIssuer)
		upCookie, _ := upSessions.create("upstream-bob")
		browser.Jar.SetCookies(upOrigin, []*http.Cookie{{Name: "up_op", Value: upCookie, Path: "/", Secure: true}})

		state, nonce, verifier := oauth2.GenerateVerifier(), oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
		r1, err := browser.Get(rpCfg.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)))
		check(t, err)
		r1 = follow(t, browser, r1)
		r1.Body.Close()

		r2, err := browser.Get(r1.Header.Get("Location"))
		check(t, err)
		r2 = follow(t, browser, r2)
		var upConsent ax.FormPrompt
		check(t, json.NewDecoder(r2.Body).Decode(&upConsent))
		r2.Body.Close()

		upApp, err := http.NewRequest(http.MethodPost, upIssuer+"/choose", strings.NewReader(url.Values{
			"id": {string(upConsent.ID)}, "csrf": {upConsent.CSRF}, "scope": upConsent.Scopes,
		}.Encode()))
		check(t, err)
		upApp.Header.Set("Origin", upIssuer)
		upApp.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r3, err := browser.Do(upApp)
		check(t, err)
		r3.Body.Close()

		r4, err := browser.Get(r3.Header.Get("Location"))
		check(t, err)
		r4.Body.Close()
		if r4.StatusCode != http.StatusForbidden {
			t.Fatalf("unlinked user with identical email got status=%d, want 403 Forbidden (no email auto-merge)", r4.StatusCode)
		}
	}
}
