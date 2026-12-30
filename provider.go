package authxly

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/apus-run/authxly/internal/check"
)

// OAuth2Provider handles authorization and token exchange.
type OAuth2Provider interface {
	Authorize(http.ResponseWriter, *http.Request)
	Token(http.ResponseWriter, *http.Request)
}

// OIDCProvider exposes issuer metadata, public keys and UserInfo.
type OIDCProvider interface {
	Discovery(http.ResponseWriter, *http.Request)
	JWKS(http.ResponseWriter, *http.Request)
	UserInfo(http.ResponseWriter, *http.Request)
}

// Provider combines protocol operations. Routing remains an http.Handler concern.
type Provider interface {
	OAuth2Provider
	OIDCProvider
}

// Dependencies groups host services shared by the protocol adapters.
// Zero optional fields disable the corresponding capability.
type Dependencies struct {
	Store          Store
	ClientRegistry ClientRegistry
	Browser        Browser
	Tokens         Tokens
	Extensions     Extensions
	Claims         ClaimsSource
	KeySet         KeySet
}

// Browser configures login, consent and session termination.
type Browser struct {
	Login      Current
	Status     SessionStatus
	Policy     Policy
	UI         UI
	Consents   ConsentStore
	ConsentTTL time.Duration
	EndSession EndSession
	Logout     func(http.ResponseWriter, *http.Request, LogoutConfirmation)
	// GrantIssued receives an internal grant reference after commit. Never send it to an RP.
	GrantIssued func(context.Context, string, Access)
}

// Tokens enables service accounts, resource endpoints and refresh rotation.
type Tokens struct {
	AllowService AllowService
	// ResourceAuth authenticates a resource server and returns its audience.
	// Setting it enables introspection and revocation together.
	ResourceAuth func(ctx context.Context, id, secret string) (string, error)
	Refresh      *RefreshConfig
}

// Extensions contains the optional Fosite protocol extensions.
type Extensions struct {
	Device   *DeviceConfig
	Exchange *ExchangeConfig
	PAR      *PARConfig
	JAR      *JARConfig
	// DPoP checks token endpoint proofs only. Tokens remain Bearer.
	DPoP *DPoPConfig
}

// ConsentDuration returns the effective TTL for newly remembered consents.
func (h Dependencies) ConsentDuration() time.Duration {
	if h.Browser.ConsentTTL > 0 {
		return h.Browser.ConsentTTL
	}
	return DefaultConsentTTL
}

func (h Dependencies) Bound(ctx context.Context, ref string, a Access) error {
	return Check(ctx, WithSession(h.Browser.Policy, h.Browser.Status, ref), a)
}

// NotifyGrantIssued invokes GrantIssued if configured, isolating any panic
// so an external observer failure cannot abort an already-committed grant flow.
func (h Dependencies) NotifyGrantIssued(ctx context.Context, grantRef string, a Access) {
	if h.Browser.GrantIssued == nil {
		return
	}
	a.Scopes = append([]string(nil), a.Scopes...)
	defer func() { _ = recover() }()
	h.Browser.GrantIssued(ctx, grantRef, a)
}

func Wrap(h http.Handler, outerToInner ...Middleware) http.Handler {
	for i := len(outerToInner) - 1; i >= 0; i-- {
		h = outerToInner[i](h)
	}
	return h
}

// Routes names exact endpoint paths relative to the mounted handler.
// Discovery and JWKS default to the standard discovery path and /jwks.
type Routes struct{ Authorize, Token, UserInfo, Discovery, JWKS string }

func (r Routes) checked() (Routes, error) {
	if r.Discovery == "" {
		r.Discovery = "/.well-known/openid-configuration"
	}
	if r.JWKS == "" {
		r.JWKS = "/jwks"
	}
	seen := make(map[string]string, 5)
	for _, item := range []struct{ name, path string }{
		{"Authorize", r.Authorize},
		{"Token", r.Token},
		{"UserInfo", r.UserInfo},
		{"Discovery", r.Discovery},
		{"JWKS", r.JWKS},
	} {
		p := item.path
		if !strings.HasPrefix(p, "/") || p == "/" || path.Clean(p) != p || strings.ContainsAny(p, "?#%{}*\\") || strings.IndexFunc(p, unicode.IsControl) >= 0 || strings.IndexFunc(p, unicode.IsSpace) >= 0 {
			return Routes{}, fmt.Errorf("authxly: invalid %s path", item.name)
		}
		if other := seen[p]; other != "" {
			return Routes{}, fmt.Errorf("authxly: %s path conflicts with %s", item.name, other)
		}
		seen[p] = item.name
	}
	return r, nil
}

// Bind adapts a native HTTP router. Methods require their configured request path.
func (r Routes) Bind(h http.Handler) (Provider, error) {
	if check.Nil(h) {
		return nil, errors.New("authxly: missing handler")
	}
	r, e := r.checked()
	if e != nil {
		return nil, e
	}
	return r.bind(h), nil
}

// Decorate preserves the original HTTP router for all non-protocol routes.
func (r Routes) Decorate(h http.Handler, ds ...Decorator) (http.Handler, error) {
	if check.Nil(h) {
		return nil, errors.New("authxly: missing handler")
	}
	r, e := r.checked()
	if e != nil {
		return nil, e
	}
	p, ok := h.(Provider)
	if !ok {
		if len(ds) == 0 {
			return h, nil
		}
		p = r.bind(h)
	}
	return r.dispatch(p, h, ds)
}

// Handler dispatches to the outermost methods, including for a custom composition.
// A nil fallback returns 404. Engines use their original login and callback router.
func (r Routes) Handler(p Provider, fallback http.Handler, ds ...Decorator) (http.Handler, error) {
	if check.Nil(p) {
		return nil, errors.New("authxly: missing provider")
	}
	r, e := r.checked()
	if e != nil {
		return nil, e
	}
	if fallback == nil {
		fallback = http.NotFoundHandler()
	} else if check.Nil(fallback) {
		return nil, errors.New("authxly: typed nil fallback")
	}
	return r.dispatch(p, fallback, ds)
}

func (r Routes) dispatch(p Provider, fallback http.Handler, ds []Decorator) (http.Handler, error) {
	for i, d := range ds {
		if d == nil {
			return nil, fmt.Errorf("authxly: decorator[%d] is nil", i)
		}
	}
	for i := len(ds) - 1; i >= 0; i-- {
		p = ds[i](p)
		if check.Nil(p) {
			return nil, fmt.Errorf("authxly: decorator[%d] returned nil", i)
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch q.URL.Path {
		case r.Authorize:
			p.Authorize(w, q)
		case r.Token:
			p.Token(w, q)
		case r.UserInfo:
			p.UserInfo(w, q)
		case r.Discovery:
			p.Discovery(w, q)
		case r.JWKS:
			p.JWKS(w, q)
		default:
			fallback.ServeHTTP(w, q)
		}
	}), nil
}

func validScope(scope string) bool {
	if scope == "" {
		return false
	}
	for _, r := range scope {
		if r < 0x21 || r > 0x7e || r == 0x22 || r == 0x5c {
			return false
		}
	}
	return true
}

// Check requires every scope, including at redemption and token use.
func Check(ctx context.Context, p Policy, a Access) error {
	d, err := Decide(ctx, p, a)
	if err != nil {
		return err
	}
	if len(d.Scopes) != len(a.Scopes) {
		return ErrDenied
	}
	return nil
}

// Decide validates the requested scopes and accepts only a nonempty subset.
func Decide(ctx context.Context, p Policy, a Access) (Decision, error) {
	if err := ctx.Err(); err != nil {
		return Decision{}, err
	}
	if check.Nil(p) || a.Subject == "" || a.ClientID == "" || a.Audience == "" || !scopeSubset(a.Scopes, a.Scopes) {
		return Decision{}, ErrDenied
	}
	requested := a.Scopes
	a.Scopes = slices.Clone(requested)
	d, err := p.Decide(ctx, a)
	if err != nil {
		return Decision{}, err
	}
	if err := ctx.Err(); err != nil {
		return Decision{}, err
	}
	if !scopeSubset(d.Scopes, requested) {
		return Decision{Reason: d.Reason}, ErrDenied
	}
	d.Scopes = slices.Clone(d.Scopes)
	return d, nil
}

// WithSession checks the active session before evaluating the policy.
func WithSession(next Policy, status SessionStatus, ref string) Policy {
	return DecisionFunc(func(ctx context.Context, a Access) (Decision, error) {
		if check.Nil(next) || check.Nil(status) || ref == "" || a.Subject == "" {
			return Decision{}, ErrDenied
		}
		if err := ctx.Err(); err != nil {
			return Decision{}, err
		}
		ok, err := status.Active(ctx, ref, a.Subject)
		if err != nil || !ok {
			return Decision{}, err
		}
		if err := ctx.Err(); err != nil {
			return Decision{}, err
		}
		return next.Decide(ctx, a)
	})
}

// AllOf intersects decisions about the same original request.
func AllOf(policies ...Policy) Policy {
	ps := slices.Clone(policies)
	return DecisionFunc(func(ctx context.Context, a Access) (Decision, error) {
		if len(ps) == 0 {
			return Decision{}, ErrDenied
		}
		scopes := slices.Clone(a.Scopes)
		for _, p := range ps {
			d, err := Decide(ctx, p, a)
			if err != nil {
				return d, err
			}
			scopes = slices.DeleteFunc(scopes, func(s string) bool { return !slices.Contains(d.Scopes, s) })
			if len(scopes) == 0 {
				return Decision{Reason: d.Reason}, ErrDenied
			}
		}
		return Decision{Scopes: scopes}, nil
	})
}
