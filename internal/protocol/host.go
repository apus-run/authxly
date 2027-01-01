// Package protocol is the integration contract for official protocol engines.
// Keep ledger implementation details and adapter configuration on opposite sides.
package protocol

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/check"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/model"
)

// Host groups host services shared by the protocol adapters.
// Zero optional fields disable the corresponding capability.
type Host struct {
	Issuer, Audience string
	Resources        []string
	Store            ax.Store
	ClientRegistry   ax.ClientRegistry
	Browser          Browser
	Tokens           ax.Tokens
	Extensions       Extensions
	Claims           ax.ClaimsSource
	KeySet           ax.KeySet
}

// Browser configures login, consent and session termination.
type Browser struct {
	Login      ax.Current
	Status     ax.SessionStatus
	Policy     ax.Policy
	UI         ax.UI
	Consents   ax.ConsentStore
	ConsentTTL time.Duration
	EndSession ax.EndSession
	Logout     func(http.ResponseWriter, *http.Request, ax.LogoutConfirmation)
	// GrantIssued receives an internal grant reference after commit. Never send it to an RP.
	GrantIssued func(context.Context, ax.GrantID, ax.Access)
}

// Extensions contains the optional Fosite protocol extensions.
type Extensions struct {
	Device   *ax.DeviceConfig
	Exchange *ax.ExchangeConfig
	PAR      *ax.PARConfig
	JAR      *ax.JARConfig
	// DPoP checks token endpoint proofs only. ax.Tokens remain Bearer.
	DPoP *ax.DPoPConfig
}

// ConsentDuration returns the effective TTL for newly remembered consents.
func (h Host) ConsentDuration() time.Duration {
	if h.Browser.ConsentTTL > 0 {
		return h.Browser.ConsentTTL
	}
	return ax.DefaultConsentTTL
}

func (h Host) Bound(ctx context.Context, ref string, a ax.Access) error {
	return ax.Check(ctx, ax.WithSession(h.Browser.Policy, h.Browser.Status, ax.SessionRef(ref)), a)
}

// NotifyGrantIssued invokes GrantIssued if configured, isolating any panic
// so an external observer failure cannot abort an already-committed grant flow.
func (h Host) NotifyGrantIssued(ctx context.Context, grantRef ax.GrantID, a ax.Access) {
	if h.Browser.GrantIssued == nil {
		return
	}
	a.Scopes = append([]string(nil), a.Scopes...)
	defer func() { _ = recover() }()
	h.Browser.GrantIssued(ctx, grantRef, a)
}

// AllowMachine checks whether a client_credentials request is permitted.
// Identity scopes (openid, profile, email) are always rejected so machine tokens
// never impersonate a human user or OIDC session.
func (h Host) AllowMachine(ctx context.Context, id ax.ServiceIdentity) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if h.Tokens.AllowService == nil || id.ClientID == "" || id.Audience == "" || len(id.Scopes) == 0 {
		return ax.ErrDenied
	}
	seen := make(map[string]bool, len(id.Scopes))
	scopes := make([]string, 0, len(id.Scopes))
	for _, sc := range id.Scopes {
		if sc == "" || strings.ContainsAny(sc, " \t\r\n") || seen[sc] {
			return ax.ErrDenied
		}
		switch sc {
		case "openid", "profile", "email":
			return ax.ErrDenied
		}
		seen[sc] = true
		scopes = append(scopes, sc)
	}
	ok, err := h.Tokens.AllowService(ctx, ax.ServiceIdentity{
		ClientID: id.ClientID,
		Audience: id.Audience,
		Scopes:   scopes,
	})
	if err != nil {
		return err
	}
	if !ok {
		return ax.ErrDenied
	}
	return nil
}

// AuthorizeExchange evaluates the host AllowExchange policy and enforces
// fail-closed scope and token-type invariants.
func (h Host) AuthorizeExchange(ctx context.Context, req ax.TokenExchangeRequest) (ax.TokenExchangeDecision, error) {
	if err := ctx.Err(); err != nil {
		return ax.TokenExchangeDecision{}, err
	}
	if h.Extensions.Exchange == nil || h.Extensions.Exchange.Allow == nil {
		return ax.TokenExchangeDecision{}, ax.ErrDenied
	}
	if req.ClientID == "" || req.Subject == "" || req.TargetAudience == "" {
		return ax.TokenExchangeDecision{}, ax.ErrDenied
	}
	if req.ChainDepth == 0 {
		req.ChainDepth = 1
	}
	if !h.Extensions.Exchange.AllowsDepth(req.ChainDepth) {
		return ax.TokenExchangeDecision{}, ax.ErrDenied
	}
	if req.RequestedTokenType == "" {
		req.RequestedTokenType = ax.TokenTypeAccessToken
	}
	if req.RequestedTokenType != ax.TokenTypeAccessToken {
		return ax.TokenExchangeDecision{}, ax.ErrDenied
	}
	if (req.ActorSubject != "" || req.ActorClientID != "") && !h.Extensions.Exchange.AllowDelegation {
		return ax.TokenExchangeDecision{}, ax.ErrDenied
	}
	seen := make(map[string]bool, len(req.RequestedScopes))
	for _, sc := range req.RequestedScopes {
		if !model.ValidScope(sc) || seen[sc] {
			return ax.TokenExchangeDecision{}, ax.ErrDenied
		}
		seen[sc] = true
	}
	in := req
	in.SourceScopes = slices.Clone(req.SourceScopes)
	in.RequestedScopes = slices.Clone(req.RequestedScopes)

	dec, ok, err := h.Extensions.Exchange.Allow(ctx, in)
	if err != nil {
		return ax.TokenExchangeDecision{}, err
	}
	if !ok || dec.Audience != req.TargetAudience || len(dec.Scopes) == 0 {
		return ax.TokenExchangeDecision{}, ax.ErrDenied
	}
	clear(seen)
	outScopes := make([]string, 0, len(dec.Scopes))
	for _, sc := range dec.Scopes {
		if !model.ValidScope(sc) || seen[sc] {
			return ax.TokenExchangeDecision{}, ax.ErrDenied
		}
		if !slices.Contains(req.SourceScopes, sc) {
			return ax.TokenExchangeDecision{}, ax.ErrDenied
		}
		if len(req.RequestedScopes) > 0 && !slices.Contains(req.RequestedScopes, sc) {
			return ax.TokenExchangeDecision{}, ax.ErrDenied
		}
		seen[sc] = true
		outScopes = append(outScopes, sc)
	}
	ttl := dec.TTL
	if ttl <= 0 {
		ttl = h.Extensions.Exchange.TokenTTL()
	}
	if err := ctx.Err(); err != nil {
		return ax.TokenExchangeDecision{}, err
	}
	return ax.TokenExchangeDecision{
		Audience: dec.Audience,
		Scopes:   outScopes,
		TTL:      ttl,
	}, nil
}

// BoundRefresh checks authorization for a refresh token or its derived access token.
// Online tokens always verify both host session liveness and policy.
// Offline tokens skip the browser session liveness check only when
// Host.Tokens.Refresh.OfflineSurvivesLogout is explicitly enabled, while still
// enforcing policy, subject/client revisions, and grant/family revocations.
func (h Host) BoundRefresh(ctx context.Context, ref string, a ax.Access, offline bool) error {
	if offline && h.Tokens.Refresh != nil && h.Tokens.Refresh.OfflineSurvivesLogout {
		return ax.Check(ctx, h.Browser.Policy, a)
	}
	return h.Bound(ctx, ref, a)
}

// ResolveClient validates registry output before it reaches either protocol engine.
func (h Host) ResolveClient(ctx context.Context, id string) (ax.Client, bool, error) {
	return ledger.ResolveClient(ctx, h.Registry(), ax.ClientID(id))
}

func (h Host) VerifyClient(ctx context.Context, id, secret string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	registry := h.Registry()
	if check.Nil(registry) || id == "" || secret == "" {
		return ax.ErrDenied
	}
	err := registry.VerifySecret(ctx, ax.ClientID(id), secret)
	if errors.Is(err, ax.ErrNotFound) && !errors.Is(err, ax.ErrCommitUnknown) {
		return ax.ErrDenied
	}
	return err
}

// Registry resolves the sole directory for this protocol store.
func (h Host) Registry() ax.ClientRegistry {
	if h.ClientRegistry == nil && !check.Nil(h.Store) {
		return ledger.LocalClients(h.Store)
	}
	return h.ClientRegistry
}

// ResolveClaims resolves optional custom claims via Host.Claims
// with defensive scope copying and the 19-field protocol-reserved claim guard.
func (h Host) ResolveClaims(ctx context.Context, req ax.ClaimsRequest) (map[string]any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if h.Claims == nil {
		return nil, nil
	}
	granted := req.GrantedScopes
	req.GrantedScopes = slices.Clone(granted)
	raw, err := h.Claims.Claims(ctx, req)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out := ax.SanitizeClaims(raw)
	if !slices.Contains(granted, "profile") {
		delete(out, "name")
	}
	if !slices.Contains(granted, "email") {
		delete(out, "email")
		delete(out, "email_verified")
	}
	return out, nil
}

// Bind takes one immutable snapshot. Explicit services such as key sets remain live.
func Bind(a *ax.Authority, b ax.Browser) (Host, error) {
	if a == nil {
		return Host{}, ax.ErrInvalid
	}
	c := a.Config()
	if c.Store == nil || c.Clients == nil || c.Issuer == "" {
		return Host{}, ax.ErrInvalid
	}
	return Host{
		Issuer:         c.Issuer,
		Audience:       c.Audience,
		Resources:      c.Resources,
		Store:          c.Store,
		ClientRegistry: c.Clients,
		Tokens:         c.Tokens,
		Claims:         c.Claims,
		KeySet:         c.Keys,
		Browser: Browser{
			Login:       b.Login,
			UI:          b.UI,
			EndSession:  b.EndSession,
			Logout:      b.Logout,
			GrantIssued: b.GrantIssued,
			Policy:      c.Policy,
			Status:      c.Status,
			Consents:    c.Consents,
			ConsentTTL:  c.ConsentTTL,
		},
	}, nil
}

// BindDirectory also supports the machine-only handler, which has no Authority.
func (h *Host) BindDirectory() {
	if h.ClientRegistry == nil {
		h.Store = ledger.StableStore(h.Store)
		h.ClientRegistry = h.Registry()
	}
}
