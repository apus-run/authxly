package resource

import (
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/apus-run/authxly/internal/check"
)

// Options configures Middleware behavior.
type Options struct {
	// Realm sets the WWW-Authenticate Bearer realm. Defaults to "authxly".
	Realm string
	// RequiredScopes optionally enforces that every request carries all listed scopes.
	RequiredScopes []string
}

// Middleware returns a standard net/http middleware that extracts the Bearer token,
// validates it via v, enforces optional RequiredScopes, and injects the verified
// Principal into r.Context().
//
// Error mapping follows RFC 6750 and fail-closed semantics:
//   - Missing Authorization header: 401 with WWW-Authenticate: Bearer realm="..."
//   - Malformed/inactive/mismatched token: 401 with error="invalid_token"
//   - Missing required scope: 403 with error="insufficient_scope"
//   - Validator outage or nil validator: 503 fail-closed (never allows access)
func Middleware(v Validator, opts ...Options) func(http.Handler) http.Handler {
	var cfg Options
	if len(opts) > 0 {
		cfg = opts[0]
	}
	realm := sanitizeQuoted(cfg.Realm)
	if realm == "" {
		realm = "authxly"
	}
	required := slices.Clone(cfg.RequiredScopes)
	missing := check.Nil(v)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token, err := ExtractBearer(r)
			if err != nil {
				w.Header().Set("Cache-Control", "no-store")
				if errors.Is(err, ErrMissingToken) {
					w.Header().Set("WWW-Authenticate", `Bearer realm="`+realm+`"`)
				} else {
					w.Header().Set("WWW-Authenticate", `Bearer realm="`+realm+`", error="invalid_token"`)
				}
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if missing {
				writeUnavailable(w)
				return
			}
			p, err := v.Validate(r.Context(), token)
			if err != nil {
				w.Header().Set("Cache-Control", "no-store")
				switch {
				case errors.Is(err, ErrInvalidToken):
					w.Header().Set("WWW-Authenticate", `Bearer realm="`+realm+`", error="invalid_token"`)
					w.WriteHeader(http.StatusUnauthorized)
				case errors.Is(err, ErrInsufficientScope):
					writeInsufficientScope(w, realm, required)
				default:
					writeUnavailable(w)
				}
				return
			}
			if len(required) > 0 && !p.HasAllScopes(required...) {
				writeInsufficientScope(w, realm, required)
				return
			}
			next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), p)))
		})
	}
}

// RequireScopes returns a route-level middleware that verifies the Principal in
// r.Context() holds every listed scope. Layer it inside Middleware.
func RequireScopes(scopes ...string) func(http.Handler) http.Handler {
	required := slices.Clone(scopes)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := FromContext(r.Context())
			if !ok {
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("WWW-Authenticate", `Bearer realm="authxly"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if len(required) > 0 && !p.HasAllScopes(required...) {
				writeInsufficientScope(w, "authxly", required)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func writeInsufficientScope(w http.ResponseWriter, realm string, scopes []string) {
	w.Header().Set("Cache-Control", "no-store")
	hdr := `Bearer realm="` + realm + `", error="insufficient_scope"`
	if len(scopes) > 0 {
		hdr += `, scope="` + sanitizeQuoted(strings.Join(scopes, " ")) + `"`
	}
	w.Header().Set("WWW-Authenticate", hdr)
	w.WriteHeader(http.StatusForbidden)
}

func writeUnavailable(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = io.WriteString(w, `{"error":"temporarily_unavailable"}`)
}

func sanitizeQuoted(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x20 && c <= 0x7e && c != '"' && c != '\\' {
			b.WriteByte(c)
		}
	}
	return b.String()
}
