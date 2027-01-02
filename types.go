package authxly

import "net/http"

// Middleware wraps an http.Handler.
type Middleware func(http.Handler) http.Handler

type Current interface {
	Current(*http.Request) (Identity, error)
}

type CurrentFunc func(*http.Request) (Identity, error)

func (f CurrentFunc) Current(r *http.Request) (Identity, error) {
	if f == nil {
		return Identity{}, ErrDenied
	}
	return f(r)
}
