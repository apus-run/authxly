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

type Dependencies struct {
	// GrantIssued receives an internal grant reference after commit. Never expose it to the RP.
	GrantIssued func(context.Context, string, Access)
	Consent     func(http.ResponseWriter, *http.Request, Consent)
	// BeginLogin is invoked when authorization requires authentication or reauthentication
	// (unauthenticated, prompt=login, or max_age exceeded). If nil, unauthenticated
	// requests return 401.
	BeginLogin func(http.ResponseWriter, *http.Request, LoginRequest)
	// EndSession terminates the exact host session identified by sessionRef.
	// Setting EndSession enables the RP-Initiated logout endpoint and advertises
	// end_session_endpoint in discovery.
	EndSession EndSession
	// Logout renders the logout confirmation page. If nil when EndSession is set,
	// a minimal safe confirmation form is rendered.
	Logout  func(http.ResponseWriter, *http.Request, LogoutConfirmation)
	Store   Store
	Login   Current
	Status  SessionStatus
	Policy  Policy
	Profile ProfileFunc
	// ReadProfile optionally supersedes Profile to supply name, email, and email_verified
	// claims gated strictly by grantedScopes ("profile" and "email").
	ReadProfile ReadProfile
	// ResourceAuth enables introspection and revocation together. Return the authenticated
	// resource audience, ErrDenied for invalid credentials, or an operational error.
	ResourceAuth func(ctx context.Context, id, secret string) (string, error)
	// AllowService optionally enables machine-to-machine client_credentials token issuance.
	// When nil, client_credentials is disabled and omitted from discovery metadata.
	AllowService AllowService
	// Refresh optionally enables refresh_token issuance, single-use rotation, and family
	// revocation. When nil, refresh_token is disabled and omitted from discovery metadata.
	Refresh *RefreshConfig
	// Consents optionally enables remembered user consent so repeat authorization
	// requests whose scopes are already covered by a valid, unexpired consent for
	// the current client revision can skip re-prompting (and allow prompt=none to
	// succeed). When nil, every authorization requires interactive consent.
	Consents ConsentStore
	// ConsentTTL controls how long newly approved consents are remembered when
	// Consents is non-nil. Defaults to DefaultConsentTTL (30 days) when <= 0.
	ConsentTTL time.Duration
	// KeySet optionally supplies a dynamic crypto.Signer-backed signing and
	// verification key set for zero-restart key rotation (KMS/HSM compatible).
	KeySet KeySet
	// ClaimsSource optionally supplies custom claims for ID Tokens and UserInfo.
	// All 19 OIDC/OAuth2 protocol-reserved claims are automatically stripped.
	ClaimsSource ClaimsSource
	// LookupClient optionally resolves dynamic ClientView metadata per request
	// without exposing secrets. Ledger.LookupClient satisfies this signature.
	LookupClient LookupClient
	// AuthenticateClient optionally verifies confidential client secrets
	// independently of ClientView metadata. Ledger.VerifyClientSecret satisfies
	// this signature.
	AuthenticateClient ClientAuthenticator
	// Device optionally enables the RFC 8628 Device Authorization Grant.
	// When nil, device endpoints and grant_type are disabled and omitted from
	// discovery metadata.
	Device *DeviceConfig
	// Exchange optionally enables the RFC 8693 OAuth 2.0 Token Exchange grant.
	// When nil, token exchange is disabled and omitted from discovery metadata.
	Exchange *ExchangeConfig
	// PAR optionally enables RFC 9126 Pushed Authorization Requests.
	// When nil, the /par endpoint is disabled and omitted from discovery metadata.
	PAR *PARConfig
	// DPoP optionally enables RFC 9449 Demonstrating Proof of Possession (DPoP).
	// When nil, DPoP metadata is omitted from discovery.
	DPoP *DPoPConfig
	// JAR optionally enables RFC 9101 JWT-Secured Authorization Requests.
	// When nil, signed request objects are rejected and omitted from discovery.
	JAR *JARConfig
}

// ConsentDuration returns the effective TTL for newly remembered consents.
func (h Dependencies) ConsentDuration() time.Duration {
	if h.ConsentTTL > 0 {
		return h.ConsentTTL
	}
	return DefaultConsentTTL
}

func (h Dependencies) Bound(ctx context.Context, ref string, a Access) error {
	return Check(ctx, WithSession(h.Policy, h.Status, ref), a)
}

// ResolveClient resolves dynamic client metadata via LookupClient if configured,
// returning defensive copies of slice fields.
func (h Dependencies) ResolveClient(ctx context.Context, id string) (ClientView, bool, error) {
	if err := ctx.Err(); err != nil {
		return ClientView{}, false, err
	}
	if h.LookupClient == nil || id == "" {
		return ClientView{}, false, nil
	}
	v, found, err := h.LookupClient(ctx, id)
	if err != nil || !found {
		return ClientView{}, false, err
	}
	v.RedirectURIs = slices.Clone(v.RedirectURIs)
	v.LogoutRedirectURIs = slices.Clone(v.LogoutRedirectURIs)
	v.Scopes = slices.Clone(v.Scopes)
	v.Audiences = slices.Clone(v.Audiences)
	return v, true, nil
}

// VerifyClient authenticates a confidential client secret via AuthenticateClient.
// Missing authenticator or empty inputs fail closed with ErrDenied.
func (h Dependencies) VerifyClient(ctx context.Context, clientID, secret string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if h.AuthenticateClient == nil || clientID == "" || secret == "" {
		return ErrDenied
	}
	return h.AuthenticateClient(ctx, clientID, secret)
}

// NotifyGrantIssued invokes GrantIssued if configured, isolating any panic
// so an external observer failure cannot abort an already-committed grant flow.
func (h Dependencies) NotifyGrantIssued(ctx context.Context, grantRef string, a Access) {
	if h.GrantIssued == nil {
		return
	}
	a.Scopes = append([]string(nil), a.Scopes...)
	defer func() { _ = recover() }()
	h.GrantIssued(ctx, grantRef, a)
}

// UserClaims resolves optional identity claims strictly filtered by grantedScopes.
// Only "profile" releases Name, and only "email" releases Email and EmailVerified.
func (h Dependencies) UserClaims(ctx context.Context, subject, clientID string, grantedScopes []string) (Profile, error) {
	if err := ctx.Err(); err != nil {
		return Profile{}, err
	}
	wantProfile := false
	wantEmail := false
	for _, s := range grantedScopes {
		switch s {
		case "profile":
			wantProfile = true
		case "email":
			wantEmail = true
		}
	}
	if !wantProfile && !wantEmail {
		return Profile{}, nil
	}
	if h.ReadProfile != nil {
		scopesCopy := append([]string(nil), grantedScopes...)
		raw, err := h.ReadProfile(ctx, subject, clientID, scopesCopy)
		if err != nil {
			return Profile{}, err
		}
		var out Profile
		if wantProfile {
			out.Name = raw.Name
		}
		if wantEmail {
			out.Email = raw.Email
			if raw.EmailVerified != nil {
				v := *raw.EmailVerified
				out.EmailVerified = &v
			}
		}
		return out, nil
	}
	if wantProfile && h.Profile != nil {
		name, err := h.Profile(ctx, subject)
		if err != nil {
			return Profile{}, err
		}
		return Profile{Name: name}, nil
	}
	return Profile{}, nil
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
	return native{r, h}, nil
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
		p = native{r, h}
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

type native struct {
	routes Routes
	h      http.Handler
}

func (n native) serve(expected string, w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != expected {
		http.NotFound(w, r)
		return
	}
	n.h.ServeHTTP(w, r)
}
func (n native) Authorize(w http.ResponseWriter, r *http.Request) { n.serve(n.routes.Authorize, w, r) }
func (n native) Token(w http.ResponseWriter, r *http.Request)     { n.serve(n.routes.Token, w, r) }
func (n native) UserInfo(w http.ResponseWriter, r *http.Request)  { n.serve(n.routes.UserInfo, w, r) }
func (n native) Discovery(w http.ResponseWriter, r *http.Request) { n.serve(n.routes.Discovery, w, r) }
func (n native) JWKS(w http.ResponseWriter, r *http.Request)      { n.serve(n.routes.JWKS, w, r) }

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

func Check(c context.Context, p Policy, a Access) error {
	if err := c.Err(); err != nil {
		return err
	}
	if p == nil || a.Subject == "" || a.ClientID == "" || a.Audience == "" || len(a.Scopes) == 0 {
		return ErrDenied
	}
	for _, scope := range a.Scopes {
		if !validScope(scope) {
			return ErrDenied
		}
	}
	a.Scopes = slices.Clone(a.Scopes)
	ok, err := p.Allow(c, a)
	if err != nil {
		return err
	}
	if !ok {
		return ErrDenied
	}
	return c.Err()
}

// WithSession narrows a decision by querying SessionStatus at the point of use.
// A missing or expired login cannot be overridden by a policy result.
// The returned object belongs to one request.
func WithSession(next Policy, status SessionStatus, ref string) Policy {
	return PolicyFunc(func(ctx context.Context, a Access) (bool, error) {
		if next == nil || status == nil || ref == "" || a.Subject == "" {
			return false, ErrDenied
		}
		if err := ctx.Err(); err != nil {
			return false, err
		}
		ok, err := status.Active(ctx, ref, a.Subject)
		if err != nil || !ok {
			return false, err
		}
		if err := ctx.Err(); err != nil {
			return false, err
		}
		return next.Allow(ctx, a)
	})
}

// AllOf composes multiple policies by intersection (logical AND).
// Every policy must allow the access; an empty list, nil policy, or error fails closed.
func AllOf(policies ...Policy) Policy {
	ps := slices.Clone(policies)
	return PolicyFunc(func(ctx context.Context, a Access) (bool, error) {
		if len(ps) == 0 {
			return false, ErrDenied
		}
		for _, p := range ps {
			if p == nil {
				return false, ErrDenied
			}
			if err := ctx.Err(); err != nil {
				return false, err
			}
			ok, err := p.Allow(ctx, Access{
				Subject:  a.Subject,
				ClientID: a.ClientID,
				Audience: a.Audience,
				Scopes:   slices.Clone(a.Scopes),
			})
			if err != nil || !ok {
				return false, err
			}
		}
		return true, ctx.Err()
	})
}
