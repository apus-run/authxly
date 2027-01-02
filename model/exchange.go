package model

import (
	"context"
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
	ClientID        ClientID
	Subject         SubjectID
	SourceClientID  ClientID
	SourceAudience  string
	SourceScopes    []string
	SourceExpiresAt time.Time
	// ChainDepth is the depth of the proposed child. The first exchange is 1.
	ChainDepth         int
	TargetAudience     string
	RequestedScopes    []string
	ActorSubject       SubjectID
	ActorClientID      ClientID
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
// non-nil on fosite.Config. When nil, token exchange is disabled and omitted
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
