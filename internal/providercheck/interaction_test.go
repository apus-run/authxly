package providercheck_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"

	ax "github.com/apus-run/authxly"
	f "github.com/apus-run/authxly/contrib/fosite"
	"github.com/apus-run/authxly/storage/memory"
)

// The host uses only the public interaction API, independent of the protocol engine.
func testUI(render func(http.ResponseWriter, *http.Request, ax.FormPrompt)) ax.UI {
	return func(ui ax.FormInteractions) (string, http.Handler) {
		return "/choose", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, err := ax.Bind(r)
			var next ax.Redirect
			if err == nil {
				switch {
				case r.Method == "GET":
					var prompt ax.FormPrompt
					prompt, err = ui.Get(b)
					if err == nil {
						if render != nil {
							render(w, r, prompt)
						} else {
							_ = json.NewEncoder(w).Encode(prompt)
						}
						return
					}
				case r.PostForm.Get("action") == "resume":
					next, err = ui.Resume(b)
				case r.PostForm.Get("decision") == "deny":
					next, err = ui.Deny(b)
				default:
					next, err = ui.Approve(b, ax.GrantDecision{Scopes: r.PostForm["scope"], Remember: r.PostForm.Get("remember") == "true", Offline: r.PostForm.Get("offline_access") == "approve"})
				}
			}
			if err != nil {
				if ax.IsDenied(err) {
					w.WriteHeader(403)
				} else {
					w.WriteHeader(503)
				}
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func TestPartialConsent(t *testing.T) {
	for _, engine := range []string{"fosite", "zitadel"} {
		t.Run(engine, func(t *testing.T) {
			const issuer = "https://id.example"
			secret := oauth2.GenerateVerifier()
			scopes := []string{"openid", "profile", "email"}
			reg, err := ax.NewStaticClients(ax.StaticClient{
				Secret: secret,
				Client: ax.Client{
					ID:           "web",
					Revision:     "v1",
					Enabled:      true,
					GrantTypes:   []ax.GrantType{ax.GrantTypeAuthorizationCode},
					Audiences:    []string{"api"},
					Scopes:       scopes,
					RedirectURIs: []string{callback},
				},
			})
			check(t, err)
			var issued []string
			denied := "email"
			origin := issuer
			store := memory.New()
			at := time.Now().UTC().Add(-time.Minute)
			deps := setup{
				Config: ax.Config{
					Store:   store,
					Clients: reg,
					Claims: ax.ReadProfile(func(context.Context, string, string, []string) (ax.Profile, error) {
						t.Fatal("released unapproved claims")
						return ax.Profile{}, nil
					}),
					Consents: newAdmin(t, store).Consents(),
					Status:   ax.StatusFunc(func(context.Context, ax.SessionRef, ax.SubjectID) (bool, error) { return true, nil }),
					Policy: ax.DecisionFunc(func(_ context.Context, a ax.Access) (ax.Decision, error) {
						return ax.Decision{Scopes: slices.DeleteFunc(a.Scopes, func(s string) bool { return s == denied })}, nil
					}),
					Tokens: ax.Tokens{ResourceAuth: resource},
				},
				HTTP: f.Config{Browser: ax.Browser{
					UI: ax.FormUI("/choose", func(w http.ResponseWriter, _ *http.Request, p ax.FormPrompt) {
						_ = json.NewEncoder(w).Encode(p)
					}),
					Login: ax.CurrentFunc(func(*http.Request) (ax.Identity, error) {
						return ax.Identity{Subject: "alice", SessionRef: "session", AuthTime: at, ACR: "level2", AMR: []string{"pwd", "otp"}}, nil
					}),
					GrantIssued: func(_ context.Context, _ ax.GrantID, a ax.Access) { issued = a.Scopes },
				}},
			}
			h := build(t, engine, issuer, secret, deps)
			var cookies []*http.Cookie
			call := func(target string, form url.Values, auth string) *httptest.ResponseRecorder {
				t.Helper()
				method := "GET"
				if form != nil {
					method = "POST"
				}
				r := httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
				if form != nil {
					r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					r.Header.Set("Origin", origin)
				}
				for _, c := range cookies {
					r.AddCookie(c)
				}
				if auth == "web" {
					r.SetBasicAuth(auth, secret)
				} else if auth == "rs" {
					r.SetBasicAuth(auth, "resource-test")
				} else if auth != "" {
					r.Header.Set("Authorization", "Bearer "+auth)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if cs := w.Result().Cookies(); len(cs) > 0 {
					cookies = cs
				}
				return w
			}
			var m struct {
				Authorize string `json:"authorization_endpoint"`
				Token     string `json:"token_endpoint"`
				Inspect   string `json:"introspection_endpoint"`
				User      string `json:"userinfo_endpoint"`
			}
			check(t, json.Unmarshal(call(issuer+"/.well-known/openid-configuration", nil, "").Body.Bytes(), &m))
			cfg := oauth2.Config{Endpoint: oauth2.Endpoint{AuthURL: m.Authorize}, ClientID: "web", Scopes: scopes, RedirectURL: callback}
			state, v := oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
			u := cfg.AuthCodeURL(state, oauth2.SetAuthURLParam("nonce", oauth2.GenerateVerifier()), oauth2.S256ChallengeOption(v))
			location := func(w *httptest.ResponseRecorder) string {
				t.Helper()
				dest, err := w.Result().Location()
				if err != nil {
					t.Fatalf("missing redirect: HTTP %d", w.Code)
				}
				return dest.String()
			}
			target := location(call(u, nil, ""))
			var p ax.FormPrompt
			check(t, json.Unmarshal(call(target, nil, "").Body.Bytes(), &p))
			if p.Kind != ax.PromptConsent || !slices.Equal(p.Scopes, []string{"openid", "profile"}) {
				t.Fatalf("prompt scopes %v", p.Scopes)
			}
			post := func(selected ...string) *httptest.ResponseRecorder {
				return call(issuer+"/choose", url.Values{"id": {string(p.ID)}, "csrf": {p.CSRF}, "scope": selected, "remember": {"yes"}, "decision": {"approve"}}, "")
			}
			for _, invalid := range [][]string{nil, {"profile"}, {"openid", "openid"}, {"openid", "email"}} {
				if w := post(invalid...); w.Code != 403 || w.Header().Get("Location") != "" || issued != nil {
					t.Fatalf("invalid selection %v: %d", invalid, w.Code)
				}
			}
			origin = "https://other.example"
			if w := post("openid"); w.Code != 403 {
				t.Fatal("accepted other origin")
			}
			origin = issuer
			denied = ""
			if w := post("openid", "email"); w.Code != 403 {
				t.Fatal("granted scope absent from original display")
			}
			denied = "profile"
			if w := post("openid", "profile"); w.Code != 403 {
				t.Fatal("granted withdrawn scope")
			}
			denied = "email"
			dest := location(post("openid"))
			if w := call(target, nil, ""); w.Code != 403 {
				t.Errorf("consent still displayed after approval: %d", w.Code)
			}
			if w := post("openid"); w.Code != 403 {
				t.Fatalf("repeated consent: %d", w.Code)
			}
			if engine == "zitadel" {
				dest = location(call(dest, nil, ""))
			}
			cb, err := url.Parse(dest)
			check(t, err)
			if cb.Query().Get("state") != state || cb.Query().Get("code") == "" || !slices.Equal(issued, []string{"openid"}) {
				t.Fatal("wrong callback or grant", issued)
			}
			w := call(m.Token, url.Values{"grant_type": {"authorization_code"}, "redirect_uri": {callback}, "code": {cb.Query().Get("code")}, "code_verifier": {v}}, "web")
			var token struct {
				Access string `json:"access_token"`
				ID     string `json:"id_token"`
				Scope  string
			}
			check(t, json.Unmarshal(w.Body.Bytes(), &token))
			if w.Code != 200 || token.Scope != "openid" || token.Access == "" {
				t.Fatalf("token: HTTP %d scope %q", w.Code, token.Scope)
			}
			parts := strings.Split(token.ID, ".")
			if len(parts) != 3 {
				t.Fatal("missing ID token")
			}
			claims, err := base64.RawURLEncoding.DecodeString(parts[1])
			check(t, err)
			var facts struct {
				ACR string
				AMR []string
			}
			check(t, json.Unmarshal(claims, &facts))
			if facts.ACR != "level2" || !slices.Equal(facts.AMR, []string{"pwd", "otp"}) {
				t.Fatal("missing authentication facts", facts)
			}
			var info struct {
				Active bool
				Scope  string
			}
			check(t, json.Unmarshal(call(m.Inspect, url.Values{"token": {token.Access}}, "rs").Body.Bytes(), &info))
			if !info.Active || info.Scope != "openid" {
				t.Fatal(info)
			}
			if w := call(m.User, nil, token.Access); w.Code != 200 || strings.Contains(w.Body.String(), "email") || strings.Contains(w.Body.String(), "name") {
				t.Fatal("unexpected UserInfo", w.Code)
			}
			// Remember only what the user selected. A wider request still requires consent.
			silent := func(scopes ...string) url.Values {
				cfg.Scopes = scopes
				urlStr := cfg.AuthCodeURL(state, oauth2.SetAuthURLParam("nonce", oauth2.GenerateVerifier()), oauth2.S256ChallengeOption(v), oauth2.SetAuthURLParam("prompt", "none"))
				dest := location(call(urlStr, nil, ""))
				if engine == "zitadel" && !strings.HasPrefix(dest, callback) {
					dest = location(call(dest, nil, ""))
				}
				u, err := url.Parse(dest)
				check(t, err)
				if u.Query().Get("state") != state {
					t.Fatal("lost state")
				}
				return u.Query()
			}
			if q := silent("openid", "profile"); q.Get("error") != "consent_required" || q.Has("code") {
				t.Fatal("remembered unapproved profile")
			}
			if q := silent("openid"); q.Get("code") == "" {
				t.Fatal("did not remember selected scope")
			}
			denied = "openid"
			if q := silent("openid", "profile"); q.Get("error") != "access_denied" || q.Has("code") {
				t.Fatal("OIDC approval without openid")
			}
			info.Active = true
			check(t, json.Unmarshal(call(m.Inspect, url.Values{"token": {token.Access}}, "rs").Body.Bytes(), &info))
			if info.Active {
				t.Fatal("token active after policy withdrawal")
			}
		})
	}
}

func follow(t *testing.T, cl *http.Client, res *http.Response) *http.Response {
	t.Helper()
	res.Body.Close()
	loc, err := res.Location()
	check(t, err)
	next, err := cl.Get(loc.String())
	check(t, err)
	return next
}

func resume(t *testing.T, cl *http.Client, issuer string, p ax.FormPrompt, path string) *http.Response {
	t.Helper()
	req, err := http.NewRequest("POST", issuer+path, strings.NewReader(url.Values{"action": {"resume"}, "id": {string(p.ID)}, "csrf": {p.CSRF}}.Encode()))
	check(t, err)
	req.Header.Set("Origin", issuer)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := cl.Do(req)
	check(t, err)
	if res.StatusCode == 303 {
		return follow(t, cl, res)
	}
	return res
}
