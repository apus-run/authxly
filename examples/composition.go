package consumer

import (
	"net/http"

	ax "github.com/apus-run/authxly"
)

// Composite keeps the two capabilities independent. The host must ensure
// that the issuer, client, signing keys and grant state agree.
type Composite struct {
	ax.OAuth2Provider
	ax.OIDCProvider
}

var _ ax.Provider = Composite{}

// Each function accepts only the methods it needs.
func MountOAuth2(mux *http.ServeMux, p ax.OAuth2Provider) {
	mux.HandleFunc("GET /authorize", p.Authorize)
	mux.HandleFunc("POST /token", p.Token)
}
func MountOIDC(mux *http.ServeMux, p ax.OIDCProvider) {
	mux.HandleFunc("GET /.well-known/openid-configuration", p.Discovery)
	mux.HandleFunc("GET /jwks", p.JWKS)
	mux.HandleFunc("GET /userinfo", p.UserInfo)
}

// Mount these paths only when they match the issuer's advertised URLs.
// Keep login, approval and callback routes available via fallback.
func Combined(o ax.OAuth2Provider, i ax.OIDCProvider, fallback http.Handler, ds ...ax.Decorator) (http.Handler, error) {
	routes := ax.Routes{Authorize: "/authorize", Token: "/token", UserInfo: "/userinfo"}
	return routes.Handler(Composite{o, i}, fallback, ds...)
}
