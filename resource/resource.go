// Package resource provides zero-dependency OAuth 2.0 Resource Server (RS)
// protection middleware, RFC 6750 Bearer token extraction, and RFC 7662 online
// token introspection with fail-closed 503 semantics.
package resource

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
)

var (
	// ErrMissingToken indicates that the request carried no Authorization header.
	ErrMissingToken = errors.New("resource: missing bearer token")
	// ErrInvalidToken indicates a malformed, inactive, expired, or mismatched token.
	ErrInvalidToken = errors.New("resource: invalid token")
	// ErrInsufficientScope indicates a valid token lacking required scope(s).
	ErrInsufficientScope = errors.New("resource: insufficient scope")
	// ErrUnavailable indicates an introspection or dependency outage; callers must fail closed.
	ErrUnavailable = errors.New("resource: validation unavailable")
)

// Principal holds the verified token attributes attached to the request context
// after successful validation.
type Principal struct {
	Issuer    string
	Subject   string
	ClientID  string
	Audience  string
	Scopes    []string
	TokenType string
	ExpiresAt time.Time
}

// HasScope reports whether the principal was granted the given scope.
func (p Principal) HasScope(scope string) bool {
	return scope != "" && slices.Contains(p.Scopes, scope)
}

// HasAllScopes reports whether the principal holds every required scope.
func (p Principal) HasAllScopes(scopes ...string) bool {
	for _, sc := range scopes {
		if !p.HasScope(sc) {
			return false
		}
	}
	return true
}

// HasAnyScope reports whether the principal holds at least one of the given scopes.
func (p Principal) HasAnyScope(scopes ...string) bool {
	for _, sc := range scopes {
		if p.HasScope(sc) {
			return true
		}
	}
	return false
}

type principalKey struct{}

// WithPrincipal returns a child context carrying a defensive copy of p.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	p.Scopes = slices.Clone(p.Scopes)
	return context.WithValue(ctx, principalKey{}, p)
}

// FromContext retrieves the verified Principal stored by Middleware.
func FromContext(ctx context.Context) (Principal, bool) {
	if ctx == nil {
		return Principal{}, false
	}
	p, ok := ctx.Value(principalKey{}).(Principal)
	if !ok {
		return Principal{}, false
	}
	p.Scopes = slices.Clone(p.Scopes)
	return p, true
}

// Validator validates a raw Bearer token and returns its verified Principal.
// Return ErrInvalidToken for inactive/rejected tokens, ErrInsufficientScope for
// scope denials, or any other error (such as ErrUnavailable) for operational
// outages so Middleware fails closed with HTTP 503.
type Validator interface {
	Validate(ctx context.Context, token string) (Principal, error)
}

// ValidatorFunc adapts an ordinary function to Validator.
type ValidatorFunc func(ctx context.Context, token string) (Principal, error)

func (f ValidatorFunc) Validate(ctx context.Context, token string) (Principal, error) {
	if f == nil {
		return Principal{}, ErrUnavailable
	}
	return f(ctx, token)
}

// ExtractBearer extracts a Bearer token strictly from the HTTP Authorization
// header per RFC 6750 §2.1. Query parameters and form bodies are never read.
func ExtractBearer(r *http.Request) (string, error) {
	if r == nil {
		return "", ErrMissingToken
	}
	headers := r.Header.Values("Authorization")
	if len(headers) == 0 {
		return "", ErrMissingToken
	}
	if len(headers) != 1 {
		return "", ErrInvalidToken
	}
	raw := headers[0]
	scheme, token, ok := strings.Cut(raw, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return "", ErrInvalidToken
	}
	for i := 0; i < len(token); i++ {
		b := token[i]
		// RFC 6750 b64token / visible ASCII without whitespace or control characters.
		if b <= 0x20 || b >= 0x7f {
			return "", ErrInvalidToken
		}
	}
	return token, nil
}
