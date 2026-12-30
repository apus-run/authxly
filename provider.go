package authxly

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/apus-run/authxly/internal/check"
)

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

// ResourceAuth authenticates a resource server and returns its audience.
type ResourceAuth func(ctx context.Context, id, secret string) (string, error)

// Tokens enables service accounts, resource endpoints and refresh rotation.
type Tokens struct {
	AllowService AllowService
	// ResourceAuth enables introspection and revocation together.
	ResourceAuth ResourceAuth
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
