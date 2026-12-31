package authxly

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/apus-run/authxly/internal/check"
	"github.com/apus-run/authxly/internal/ledger"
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

// AllowMachine checks whether a client_credentials request is permitted.
// Identity scopes (openid, profile, email) are always rejected so machine tokens
// never impersonate a human user or OIDC session.
func (h Dependencies) AllowMachine(ctx context.Context, id ServiceIdentity) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if h.Tokens.AllowService == nil || id.ClientID == "" || id.Audience == "" || len(id.Scopes) == 0 {
		return ErrDenied
	}
	seen := make(map[string]bool, len(id.Scopes))
	scopes := make([]string, 0, len(id.Scopes))
	for _, sc := range id.Scopes {
		if sc == "" || strings.ContainsAny(sc, " \t\r\n") || seen[sc] {
			return ErrDenied
		}
		switch sc {
		case "openid", "profile", "email":
			return ErrDenied
		}
		seen[sc] = true
		scopes = append(scopes, sc)
	}
	ok, err := h.Tokens.AllowService(ctx, ServiceIdentity{
		ClientID: id.ClientID,
		Audience: id.Audience,
		Scopes:   scopes,
	})
	if err != nil {
		return err
	}
	if !ok {
		return ErrDenied
	}
	return nil
}

// AuthorizeExchange evaluates the host AllowExchange policy and enforces
// fail-closed scope and token-type invariants.
func (h Dependencies) AuthorizeExchange(ctx context.Context, req TokenExchangeRequest) (TokenExchangeDecision, error) {
	if err := ctx.Err(); err != nil {
		return TokenExchangeDecision{}, err
	}
	if h.Extensions.Exchange == nil || h.Extensions.Exchange.Allow == nil {
		return TokenExchangeDecision{}, ErrDenied
	}
	if req.ClientID == "" || req.Subject == "" || req.TargetAudience == "" {
		return TokenExchangeDecision{}, ErrDenied
	}
	if req.ChainDepth == 0 {
		req.ChainDepth = 1
	}
	if !h.Extensions.Exchange.AllowsDepth(req.ChainDepth) {
		return TokenExchangeDecision{}, ErrDenied
	}
	if req.RequestedTokenType == "" {
		req.RequestedTokenType = TokenTypeAccessToken
	}
	if req.RequestedTokenType != TokenTypeAccessToken {
		return TokenExchangeDecision{}, ErrDenied
	}
	if (req.ActorSubject != "" || req.ActorClientID != "") && !h.Extensions.Exchange.AllowDelegation {
		return TokenExchangeDecision{}, ErrDenied
	}
	seen := make(map[string]bool, len(req.RequestedScopes))
	for _, sc := range req.RequestedScopes {
		if !ledger.ValidScope(sc) || seen[sc] {
			return TokenExchangeDecision{}, ErrDenied
		}
		seen[sc] = true
	}
	in := req
	in.SourceScopes = slices.Clone(req.SourceScopes)
	in.RequestedScopes = slices.Clone(req.RequestedScopes)

	dec, ok, err := h.Extensions.Exchange.Allow(ctx, in)
	if err != nil {
		return TokenExchangeDecision{}, err
	}
	if !ok || dec.Audience != req.TargetAudience || len(dec.Scopes) == 0 {
		return TokenExchangeDecision{}, ErrDenied
	}
	clear(seen)
	outScopes := make([]string, 0, len(dec.Scopes))
	for _, sc := range dec.Scopes {
		if !ledger.ValidScope(sc) || seen[sc] {
			return TokenExchangeDecision{}, ErrDenied
		}
		if !slices.Contains(req.SourceScopes, sc) {
			return TokenExchangeDecision{}, ErrDenied
		}
		if len(req.RequestedScopes) > 0 && !slices.Contains(req.RequestedScopes, sc) {
			return TokenExchangeDecision{}, ErrDenied
		}
		seen[sc] = true
		outScopes = append(outScopes, sc)
	}
	ttl := dec.TTL
	if ttl <= 0 {
		ttl = h.Extensions.Exchange.TokenTTL()
	}
	if err := ctx.Err(); err != nil {
		return TokenExchangeDecision{}, err
	}
	return TokenExchangeDecision{
		Audience: dec.Audience,
		Scopes:   outScopes,
		TTL:      ttl,
	}, nil
}

// BoundRefresh checks authorization for a refresh token or its derived access token.
// Online tokens always verify both host session liveness and policy.
// Offline tokens skip the browser session liveness check only when
// Dependencies.Tokens.Refresh.OfflineSurvivesLogout is explicitly enabled, while still
// enforcing policy, subject/client revisions, and grant/family revocations.
func (h Dependencies) BoundRefresh(ctx context.Context, ref string, a Access, offline bool) error {
	if offline && h.Tokens.Refresh != nil && h.Tokens.Refresh.OfflineSurvivesLogout {
		return Check(ctx, h.Browser.Policy, a)
	}
	return h.Bound(ctx, ref, a)
}

// ResolveClient validates registry output before it reaches either protocol engine.
func (h Dependencies) ResolveClient(ctx context.Context, id string) (Client, bool, error) {
	return ledger.ResolveClient(ctx, h.Registry(), id)
}

func (h Dependencies) VerifyClient(ctx context.Context, id, secret string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	registry := h.Registry()
	if check.Nil(registry) || id == "" || secret == "" {
		return ErrDenied
	}
	err := registry.VerifySecret(ctx, ClientID(id), secret)
	if errors.Is(err, ErrNotFound) && !errors.Is(err, ErrCommitUnknown) {
		return ErrDenied
	}
	return err
}

// Registry resolves the sole directory for this protocol store.
func (h Dependencies) Registry() ClientRegistry {
	if h.ClientRegistry == nil && !check.Nil(h.Store) {
		return ledger.LocalClients(h.Store)
	}
	return h.ClientRegistry
}
