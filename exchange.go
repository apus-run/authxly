package authxly

import (
	"context"
	"slices"
	"time"
)

// RFC 8693 OAuth 2.0 Token Exchange grant type and standard token type URNs.
const (
	GrantTypeTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	TokenTypeAccessToken   = "urn:ietf:params:oauth:token-type:access_token"
	TokenTypeRefreshToken  = "urn:ietf:params:oauth:token-type:refresh_token"
	TokenTypeIDToken       = "urn:ietf:params:oauth:token-type:id_token"
	TokenTypeJWT           = "urn:ietf:params:oauth:token-type:jwt"
)

const defaultExchangeAccessTTL = 599 * time.Second

// TokenExchangeRequest describes a verified RFC 8693 token exchange request
// passed to the host AllowExchange policy hook.
type TokenExchangeRequest struct {
	ClientID        string
	Subject         string
	SourceClientID  string
	SourceAudience  string
	SourceScopes    []string
	SourceExpiresAt time.Time
	// ChainDepth is the depth of the proposed child. The first exchange is 1.
	ChainDepth         int
	TargetAudience     string
	RequestedScopes    []string
	ActorSubject       string
	ActorClientID      string
	RequestedTokenType string
}

// TokenExchangeDecision is the host policy outcome for one token exchange.
type TokenExchangeDecision struct {
	Audience string
	Scopes   []string
	TTL      time.Duration
}

// AllowExchange authorizes an RFC 8693 token exchange request.
// Return (decision, true, nil) to allow, (zero, false, nil) to deny, or
// (zero, false, err) on an operational dependency failure.
type AllowExchange func(context.Context, TokenExchangeRequest) (TokenExchangeDecision, bool, error)

// ExchangeConfig enables the RFC 8693 OAuth 2.0 Token Exchange grant when
// non-nil on Dependencies. When nil, token exchange is disabled and omitted
// from discovery metadata.
type ExchangeConfig struct {
	// Allow is the required host policy hook authorizing each exchange.
	Allow AllowExchange
	// AccessTTL is the default lifetime of exchanged access tokens (default 599s).
	AccessTTL time.Duration
	// AllowDelegation permits actor_token delegation exchanges when true.
	AllowDelegation bool
	// MaxChainDepth defaults to 3. Values above 32 are rejected.
	MaxChainDepth int
}

// TokenTTL returns the effective lifetime for an exchanged access token.
func (c *ExchangeConfig) TokenTTL() time.Duration {
	if c != nil && c.AccessTTL > 0 {
		return c.AccessTTL
	}
	return defaultExchangeAccessTTL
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
		if !validScope(sc) || seen[sc] {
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
		if !validScope(sc) || seen[sc] {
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

const maxExchangeDepth = 32

// AllowsDepth checks a proposed delegation or exchange depth.
func (c ExchangeConfig) AllowsDepth(depth int) bool {
	return allowsDepth(depth, c.MaxChainDepth)
}

func allowsDepth(depth, limit int) bool {
	if limit == 0 {
		limit = 3
	}
	return depth > 0 && depth <= limit && limit <= maxExchangeDepth
}

// ParentRef links an exchange to the exact source credential. Only the
// immediate actor is stored. Earlier actors come from the verified lineage.
type ParentRef struct {
	GrantID       GrantID
	FamilyID      FamilyID
	TokenHash     Digest
	Depth         int
	ActorSubject  SubjectID
	ActorClientID ClientID
}

// Actor describes delegation for introspection. Older entries are audit data.
type Actor struct {
	Subject  SubjectID `json:"sub"`
	ClientID ClientID  `json:"client_id,omitempty"`
	Act      *Actor    `json:"act,omitempty"`
}

// ExchangeIssue binds the policy result to the credential digests that were
// inspected before calling the policy. No actor claims are supplied by the host.
type ExchangeIssue struct {
	ClientRevision                   string
	GrantID                          GrantID
	AccessHash                       string
	SubjectTokenHash, ActorTokenHash string
	SessionRef                       SessionRef
	ClientID                         ClientID
	Subject                          SubjectID
	Audience                         string
	Scopes                           []string
	TTL                              time.Duration
	MaxChainDepth                    int
}

type ExchangeResult struct {
	Issued              bool
	IssuedAt, ExpiresAt time.Time
}

// PublishExchange rechecks both credentials in the issuing transaction.
// External directory calls must complete before taking the write lock.
func (l Ledger) PublishExchange(ctx context.Context, in ExchangeIssue) (ExchangeResult, error) {
	if in.GrantID == "" || in.AccessHash == "" || in.SubjectTokenHash == "" || in.SessionRef == "" || in.Subject == "" || in.TTL <= 0 {
		return ExchangeResult{}, ErrDenied
	}
	if l.external() {
		for _, hash := range []string{in.SubjectTokenHash, in.ActorTokenHash} {
			if hash == "" {
				continue
			}
			token, err := l.InspectAccessToken(ctx, hash)
			if err != nil || token.ID == "" {
				return ExchangeResult{}, err
			}
		}
	}
	cl, err := l.externalClient(ctx, string(in.ClientID))
	if err != nil {
		return ExchangeResult{}, err
	}
	var result ExchangeResult
	err = l.Store.Update(ctx, func(tx Tx) error {
		result = ExchangeResult{}
		now := l.now()
		source, _, err := l.resolveAccess(ctx, tx, Digest(in.SubjectTokenHash), now)
		if err != nil || source.ID == "" || source.SessionRef != in.SessionRef || source.Subject != in.Subject {
			return err
		}
		if !scopeSubset(in.Scopes, source.Scopes) {
			return ErrDenied
		}
		parent := ParentRef{GrantID: source.ID, FamilyID: source.FamilyID, TokenHash: Digest(in.SubjectTokenHash), Depth: source.Parent.Depth + 1}
		if !allowsDepth(parent.Depth, in.MaxChainDepth) {
			return ErrDenied
		}
		if in.ActorTokenHash != "" {
			actor, _, err := l.resolveAccess(ctx, tx, Digest(in.ActorTokenHash), now)
			if err != nil || actor.ID == "" || actor.Subject == "" || actor.ClientID == "" {
				return err
			}
			parent.ActorSubject, parent.ActorClientID = actor.Subject, actor.ClientID
		}
		a := Access{ClientRevision: in.ClientRevision, Subject: string(source.Subject), ClientID: string(in.ClientID), Audience: in.Audience, Scopes: in.Scopes}
		grant, valid, err := l.bind(ctx, tx, string(source.SessionRef), a, "", GrantTypeTokenExchange, cl)
		if err != nil || !valid {
			return err
		}
		grant.ID, grant.Parent = in.GrantID, parent
		ttl := min(in.TTL, source.Expires.Sub(now))
		if err := issueDirect(ctx, tx, grant, Digest(in.AccessHash), now, ttl); err != nil {
			return err
		}
		if err := l.emit(ctx, tx, EventTokenExchanged, in.AccessHash, now); err != nil {
			return err
		}
		result = ExchangeResult{Issued: true, IssuedAt: now, ExpiresAt: now.Add(ttl)}
		return nil
	})
	if err != nil {
		return ExchangeResult{}, err
	}
	return result, nil
}
