package endpoints

import (
	"net/http"
	"path"
	"strings"

	ax "github.com/apus-run/authxly"
)

const (
	OAuthMetadata = "/.well-known/oauth-authorization-server"
	OIDCMetadata  = "/.well-known/openid-configuration"
)

// Mount translates external issuer paths once, before native routing. OAuth
// metadata inserts the well-known component before the path (RFC 8414 §3).
// Browser providers serve their discovery metadata at both well-known URLs.
func Mount(h http.Handler, issuer func(*http.Request) string, serviceOnly bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := issuer(r)
		u, err := ax.ParseIssuer(raw)
		p := r.URL.Path
		if err != nil || r.URL.RawPath != "" || path.Clean(p) != p || strings.Contains(p, "\\") {
			http.NotFound(w, r)
			return
		}
		switch {
		case p == OAuthMetadata+u.Path:
			p = OIDCMetadata
			if serviceOnly {
				p = OAuthMetadata
			}
		case strings.HasPrefix(p, u.Path+"/"):
			p = strings.TrimPrefix(p, u.Path)
			if p == OAuthMetadata {
				http.NotFound(w, r)
				return
			}
		default:
			http.NotFound(w, r)
			return
		}
		if p != r.URL.Path {
			r = r.Clone(r.Context())
			r.URL.Path = p
			// A path-dependent native resolver must not switch tenants after routing.
			if issuer(r) != raw {
				http.NotFound(w, r)
				return
			}
		}
		h.ServeHTTP(w, r)
	})
}
