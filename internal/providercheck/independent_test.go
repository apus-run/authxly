package providercheck_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	ax "github.com/apus-run/authxly"
	f "github.com/apus-run/authxly/contrib/fosite"
	"github.com/apus-run/authxly/storage/memory"
)

// The host never reads a form or uses the OP's UI callbacks.
func TestIndependentInteractions(t *testing.T) {
	for _, engine := range []string{"fosite", "zitadel"} {
		t.Run(engine, func(t *testing.T) {
			srv := httptest.NewUnstartedServer(nil)
			issuer := "https://" + srv.Listener.Addr().String() + "/tenant"
			secret := oauth2.GenerateVerifier()
			who := ax.Identity{Subject: "alice", SessionRef: "sess", AuthTime: time.Now().Add(-time.Hour).UTC()}
			var current atomic.Value
			current.Store(who)
			deps := setup{
				Config: ax.Config{
					Store:   memory.New(),
					Clients: testClients(t, secret),
					Status:  ax.StatusFunc(func(context.Context, ax.SessionRef, ax.SubjectID) (bool, error) { return true, nil }),
					Policy:  ax.PolicyFunc(func(context.Context, ax.Access) (bool, error) { return true, nil }),
				},
				HTTP: f.Config{Browser: ax.Browser{
					Login: ax.CurrentFunc(func(*http.Request) (ax.Identity, error) { return current.Load().(ax.Identity), nil }),
					UI:    testUI(func(http.ResponseWriter, *http.Request, ax.FormPrompt) { t.Error("unexpected form") }),
				}},
			}
			bound := buildWithAuthority(t, engine, issuer, deps)
			srv.Config.Handler = bound.handler
			srv.StartTLS()
			defer srv.Close()
			service := bound.authority.Interactions()
			cl := srv.Client()
			cl.Jar, _ = cookiejar.New(nil)
			cl.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			ctx := oidc.ClientContext(t.Context(), cl)
			p, err := oidc.NewProvider(ctx, issuer)
			check(t, err)
			cfg := oauth2.Config{ClientID: "web", ClientSecret: secret, Endpoint: p.Endpoint(), RedirectURL: callback, Scopes: []string{"openid", "profile"}}
			cfg.Endpoint.AuthStyle = oauth2.AuthStyleInHeader
			get := func(raw string, allowed bool) *url.URL {
				t.Helper()
				res, err := cl.Get(raw)
				check(t, err)
				res.Body.Close()
				if !allowed {
					if res.StatusCode != 403 || res.Header.Get("Location") != "" {
						t.Fatalf("unexpected resume result %d", res.StatusCode)
					}
					return nil
				}
				dest, err := res.Location()
				if err != nil {
					t.Fatalf("expected redirect, got %d", res.StatusCode)
				}
				return dest
			}
			resume := func(c ax.Completion) *url.URL {
				t.Helper()
				u, err := url.Parse(c.ResumeURL)
				check(t, err)
				if u.Path != "/tenant/interaction/resume" || u.Query().Get("verifier") == "" {
					t.Fatal("invalid completion")
				}
				cookieOnly := *u
				q := u.Query()
				q.Del("verifier")
				cookieOnly.RawQuery = q.Encode()
				get(cookieOnly.String(), false)
				q.Set("verifier", "wrong")
				cookieOnly.RawQuery = q.Encode()
				get(cookieOnly.String(), false)
				other := who
				other.SessionRef = "different"
				current.Store(other)
				get(c.ResumeURL, false)
				current.Store(who)
				jar := cl.Jar
				cl.Jar = nil
				get(c.ResumeURL, false)
				cl.Jar = jar
				dest := get(c.ResumeURL, true)
				get(c.ResumeURL, false)
				return dest
			}
			state, v := oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
			dest := get(cfg.AuthCodeURL(state, oidc.Nonce(oauth2.GenerateVerifier()), oauth2.S256ChallengeOption(v), oauth2.SetAuthURLParam("prompt", "login")), true)
			id := ax.InteractionID(dest.Query().Get("id"))
			prompt, err := service.Get(ctx, id)
			check(t, err)
			if prompt.Kind != ax.PromptReauthenticate {
				t.Fatalf("got %v", prompt.Kind)
			}
			_, err = service.Login(ctx, id, who)
			var denial *ax.Denial
			if !errors.Is(err, ax.ErrDenied) || !errors.As(err, &denial) || denial.Reason != ax.ReasonReauthentication {
				t.Fatalf("reauth: %v", err)
			}
			stale := who
			stale.ReauthenticatedFor = id
			if _, err := service.Login(ctx, id, stale); !ax.IsDenied(err) {
				t.Fatal("stale authentication accepted for prompt=login")
			}
			who.AuthTime = time.Now().UTC().Truncate(time.Second)
			current.Store(who)
			fresh := who
			fresh.ReauthenticatedFor = id
			login, err := service.Login(ctx, id, fresh)
			check(t, err)
			dest = resume(login)
			id = ax.InteractionID(dest.Query().Get("id"))
			prompt, err = service.Get(ctx, id)
			check(t, err)
			if prompt.Kind != ax.PromptConsent || len(prompt.Scopes) != 2 {
				t.Fatalf("bad offer %v", prompt)
			}
			decision := ax.GrantDecision{Scopes: []string{"openid"}}
			if _, err := service.Approve(ctx, id, ax.Identity{}, decision); !ax.IsDenied(err) {
				t.Fatal("missing identity")
			}
			done, err := service.Approve(ctx, id, who, decision)
			check(t, err)
			if _, err := service.Deny(ctx, id, who); !ax.IsDenied(err) {
				t.Fatal("decision reused")
			}
			dest = resume(done)
			if engine == "zitadel" {
				if dest.Query().Get("verifier") == "" {
					t.Fatal("missing OP confirmation verifier")
				}
				dest = get(dest.String(), true)
			}
			if dest.Query().Get("state") != state || dest.Query().Get("code") == "" {
				t.Fatal("missing code")
			}
			tok, err := cfg.Exchange(ctx, dest.Query().Get("code"), oauth2.VerifierOption(v))
			check(t, err)
			if tok.AccessToken == "" {
				t.Fatal("missing access token")
			}
			dest = get(cfg.AuthCodeURL(state, oidc.Nonce(oauth2.GenerateVerifier()), oauth2.S256ChallengeOption(v)), true)
			denied, err := service.Deny(ctx, ax.InteractionID(dest.Query().Get("id")), who)
			check(t, err)
			if u := resume(denied); u.Query().Get("error") != "access_denied" || u.Query().Get("code") != "" {
				t.Fatal("denial ignored")
			}
		})
	}
}
