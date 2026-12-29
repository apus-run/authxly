package authxly

import (
	"net/http"

	"github.com/apus-run/authxly/internal/check"
)

// EndpointMiddleware applies standard HTTP middleware to selected Provider
// methods. Nil fields leave those methods unchanged. Use Wrap for all routes,
// including login, approval and callbacks.
type EndpointMiddleware struct {
	Authorize, Token, UserInfo, Discovery, JWKS Middleware
}

// Decorate is a Decorator. Each configured middleware runs its constructor
// once at assembly. A nil handler result makes route assembly fail.
func (m EndpointMiddleware) Decorate(next Provider) Provider {
	if check.Nil(next) {
		return nil
	}
	wrap := func(mw Middleware, handle http.HandlerFunc) http.HandlerFunc {
		if mw == nil {
			return handle
		}
		h := mw(handle)
		if check.Nil(h) {
			return nil
		}
		return h.ServeHTTP
	}
	p := &endpoints{
		authorize: wrap(m.Authorize, next.Authorize),
		token:     wrap(m.Token, next.Token),
		userInfo:  wrap(m.UserInfo, next.UserInfo),
		discovery: wrap(m.Discovery, next.Discovery),
		jwks:      wrap(m.JWKS, next.JWKS),
	}
	if p.authorize == nil || p.token == nil || p.userInfo == nil || p.discovery == nil || p.jwks == nil {
		return nil
	}
	return p
}

// bind adapts an already validated router. Direct method calls still require
// the matching path, even when invoked outside Routes.dispatch.
func (r Routes) bind(h http.Handler) Provider {
	at := func(path string) http.HandlerFunc {
		return func(w http.ResponseWriter, req *http.Request) {
			if req.URL.Path != path {
				http.NotFound(w, req)
				return
			}
			h.ServeHTTP(w, req)
		}
	}
	return &endpoints{
		authorize: at(r.Authorize),
		token:     at(r.Token),
		userInfo:  at(r.UserInfo),
		discovery: at(r.Discovery),
		jwks:      at(r.JWKS),
	}
}

type endpoints struct {
	authorize, token, userInfo, discovery, jwks http.HandlerFunc
}

func (p *endpoints) Authorize(w http.ResponseWriter, r *http.Request) { p.authorize(w, r) }
func (p *endpoints) Token(w http.ResponseWriter, r *http.Request)     { p.token(w, r) }
func (p *endpoints) UserInfo(w http.ResponseWriter, r *http.Request)  { p.userInfo(w, r) }
func (p *endpoints) Discovery(w http.ResponseWriter, r *http.Request) { p.discovery(w, r) }
func (p *endpoints) JWKS(w http.ResponseWriter, r *http.Request)      { p.jwks(w, r) }
