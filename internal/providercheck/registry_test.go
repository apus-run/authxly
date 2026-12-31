package providercheck_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"

	ax "github.com/apus-run/authxly"
	f "github.com/apus-run/authxly/contrib/fosite"
	"github.com/apus-run/authxly/storage/memory"
)

func TestRegistryLogoutRecheck(t *testing.T) {
	const issuer = "https://id.example"
	const target = "https://rp.example/bye"
	for _, engine := range []string{"fosite", "zitadel"} {
		for _, mode := range []string{"static", "removed", "disabled", "outage"} {
			t.Run(engine+"/"+mode, func(t *testing.T) {
				// The protocol store still has a matching address. It must never be
				// consulted as a backup for the selected directory.
				store := memory.New()
				client := ax.Client{
					ID:                 "web",
					Enabled:            true,
					GrantTypes:         []ax.GrantType{ax.GrantTypeAuthorizationCode},
					Audiences:          []string{"api"},
					Scopes:             []string{"openid"},
					RedirectURIs:       []string{callback},
					LogoutRedirectURIs: []string{target},
				}
				_, err := (newAdmin(t, store)).SaveClient(t.Context(), client)
				check(t, err)
				directory := newAdmin(t, memory.New())
				client, err = directory.SaveClient(t.Context(), client)
				check(t, err)
				secret := oauth2.GenerateVerifier()
				reg := &hostRegistry{ClientRegistry: directory.Clients()}
				if mode == "static" {
					reg.ClientRegistry, err = ax.NewStaticClients(ax.StaticClient{Client: client, Secret: secret})
					check(t, err)
				}
				var confirm ax.LogoutConfirmation
				ended := 0
				deps := setup{
					Config: ax.Config{
						Store:   store,
						Clients: reg,
						Status:  ax.StatusFunc(func(context.Context, ax.SessionRef, ax.SubjectID) (bool, error) { return true, nil }),
						Policy:  ax.PolicyFunc(func(context.Context, ax.Access) (bool, error) { return true, nil }),
					},
					HTTP: f.Config{Browser: ax.Browser{
						Login: ax.CurrentFunc(func(*http.Request) (ax.Identity, error) {
							return ax.Identity{Subject: "alice", SessionRef: "s", AuthTime: time.Now()}, nil
						}),
						UI:         testUI(func(http.ResponseWriter, *http.Request, ax.FormPrompt) { t.Fatal("unexpected consent") }),
						EndSession: func(context.Context, ax.SessionRef) error { ended++; return nil },
						Logout:     func(_ http.ResponseWriter, _ *http.Request, v ax.LogoutConfirmation) { confirm = v },
					}},
				}
				h := build(t, engine, issuer, secret, deps)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, httptest.NewRequest("GET", issuer+"/.well-known/openid-configuration", nil))
				var m ssoMetadata
				check(t, json.Unmarshal(w.Body.Bytes(), &m))
				w = httptest.NewRecorder()
				h.ServeHTTP(w, httptest.NewRequest("GET", m.EndSession+"?"+url.Values{"client_id": {"web"}, "post_logout_redirect_uri": {target}, "state": {"state"}}.Encode(), nil))
				if confirm.PostLogoutRedirectURI != target || confirm.CSRF == "" {
					t.Fatalf("missing registered logout target: %d", w.Code)
				}
				switch mode {
				case "removed", "disabled":
					if mode == "removed" {
						client.LogoutRedirectURIs = nil
					} else {
						client.Enabled = false
					}
					_, err = directory.SaveClient(t.Context(), client)
					check(t, err)
				case "outage":
					reg.down.Store(true)
				}
				req := httptest.NewRequest("POST", m.EndSession, strings.NewReader(url.Values{"id": {confirm.ID}, "csrf": {confirm.CSRF}}.Encode()))
				req.Header.Set("Origin", issuer)
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				for _, cookie := range w.Result().Cookies() {
					req.AddCookie(cookie)
				}
				w = httptest.NewRecorder()
				h.ServeHTTP(w, req)
				want, status := "", 200
				if mode == "static" {
					want, status = target+"?state=state", 303
				}
				if ended != 1 || w.Code != status || w.Header().Get("Location") != want {
					t.Fatalf("logout status=%d calls=%d", w.Code, ended)
				}
			})
		}
	}
}
