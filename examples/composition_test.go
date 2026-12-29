package consumer

import (
	ax "github.com/apus-run/authxly"
	"net/http"
	"net/http/httptest"
	"testing"
)

type oauthOnly struct{}

func (oauthOnly) Authorize(w http.ResponseWriter, r *http.Request) { w.WriteHeader(202) }
func (oauthOnly) Token(w http.ResponseWriter, r *http.Request)     { w.WriteHeader(201) }

type oidcOnly struct{}

func (oidcOnly) Discovery(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }
func (oidcOnly) JWKS(w http.ResponseWriter, r *http.Request)      { w.WriteHeader(204) }
func (oidcOnly) UserInfo(w http.ResponseWriter, r *http.Request)  { w.WriteHeader(206) }

type deny struct{ ax.Provider }

func (deny) Token(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) }
func TestIndependentAndCombined(t *testing.T) {
	o, i := http.NewServeMux(), http.NewServeMux()
	MountOAuth2(o, oauthOnly{})
	MountOIDC(i, oidcOnly{})
	both, e := Combined(oauthOnly{}, oidcOnly{}, nil, func(p ax.Provider) ax.Provider { return deny{p} })
	if e != nil {
		t.Fatal(e)
	}
	for _, c := range []struct {
		method, path     string
		oauth, oidc, all int
	}{
		{"GET", "/authorize", 202, 404, 202}, {"POST", "/token", 201, 404, 403},
		{"GET", "/userinfo", 404, 206, 206}, {"GET", "/jwks", 404, 204, 204},
		{"GET", "/.well-known/openid-configuration", 404, 200, 200}, {"GET", "/other", 404, 404, 404},
	} {
		for _, x := range []struct {
			h    http.Handler
			want int
		}{{o, c.oauth}, {i, c.oidc}, {both, c.all}} {
			w := httptest.NewRecorder()
			x.h.ServeHTTP(w, httptest.NewRequest(c.method, c.path, nil))
			if w.Code != x.want {
				t.Fatalf("%s got %d want %d", c.path, w.Code, x.want)
			}
		}
	}
}
