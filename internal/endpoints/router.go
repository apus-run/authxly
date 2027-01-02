// Package endpoints builds exact protocol routes for the HTTP adapters.
package endpoints

import (
	"fmt"
	"net/http"
	"path"
	"strings"
	"unicode"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/check"
)

// Router collects registrations before invoking any host middleware.
type Router struct{ routes []route }

type route struct {
	name    ax.Endpoint
	pattern string
	handler http.Handler
}

func (r *Router) Handle(name ax.Endpoint, pattern string, h http.Handler) {
	r.routes = append(r.routes, route{name, pattern, h})
}
func (r *Router) HandleFunc(name ax.Endpoint, pattern string, h http.HandlerFunc) {
	r.Handle(name, pattern, h)
}

// Block prevents a disabled path from falling through to the native OP.
func (r *Router) Block(p string) { r.Handle("", p, http.NotFoundHandler()) }

func (r *Router) Handler(fallback http.Handler, layers ...ax.EndpointMiddleware) (http.Handler, error) {
	paths := make(map[string]bool, len(r.routes))
	names := make(map[ax.Endpoint]bool, len(r.routes))
	for _, rt := range r.routes {
		p := rt.pattern
		if method, raw, ok := strings.Cut(p, " "); ok && (method == "GET" || method == "POST") {
			p = raw
		}
		if !strings.HasPrefix(p, "/") || p == "/" || path.Clean(p) != p || strings.ContainsAny(p, "?#%{}*\\") || strings.IndexFunc(p, unicode.IsControl) >= 0 || strings.IndexFunc(p, unicode.IsSpace) >= 0 || check.Nil(rt.handler) {
			return nil, fmt.Errorf("authxly: invalid %s route: %w", rt.name, ax.ErrInvalid)
		}
		if paths[p] || rt.name != "" && names[rt.name] {
			return nil, fmt.Errorf("authxly: conflicting %s route: %w", rt.name, ax.ErrInvalid)
		}
		paths[p], names[rt.name] = true, true
	}
	mux := http.NewServeMux()
	for _, rt := range r.routes {
		h := rt.handler
		if rt.name != "" {
			for i := len(layers) - 1; i >= 0; i-- {
				if layers[i] == nil {
					return nil, fmt.Errorf("authxly: nil middleware at %d: %w", i, ax.ErrInvalid)
				}
				h = layers[i](rt.name, h)
				if check.Nil(h) {
					return nil, fmt.Errorf("authxly: middleware returned nil for %s: %w", rt.name, ax.ErrInvalid)
				}
			}
		}
		mux.Handle(rt.pattern, h)
	}
	if fallback != nil {
		mux.Handle("/", fallback)
	}
	return mux, nil
}
