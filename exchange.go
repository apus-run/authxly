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
	ClientID           string
	Subject            string
	SourceClientID     string
	SourceAudience     string
	SourceScopes       []string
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
	Act      map[string]any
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
	var actCopy map[string]any
	if len(dec.Act) > 0 {
		actCopy = make(map[string]any, len(dec.Act))
		for k, v := range dec.Act {
			actCopy[k] = v
		}
	}
	if err := ctx.Err(); err != nil {
		return TokenExchangeDecision{}, err
	}
	return TokenExchangeDecision{
		Audience: dec.Audience,
		Scopes:   outScopes,
		TTL:      ttl,
		Act:      actCopy,
	}, nil
}

// ExchangeIssue is the authorized target of a token exchange.
type ExchangeIssue struct {
	ClientRevision string // Registration used for authentication, if supplied.
	GrantID        GrantID
	AccessHash     string
	SessionRef     SessionRef
	ClientID       ClientID
	Subject        SubjectID
	Audience       string
	Scopes         []string
	TTL            time.Duration
}

func (l Ledger) PublishExchange(c context.Context, in ExchangeIssue) (bool, error) {
	grantRef, accessHash, sessionRef, ttl := string(in.GrantID), in.AccessHash, string(in.SessionRef), in.TTL
	if grantRef == "" || accessHash == "" || sessionRef == "" || ttl <= 0 {
		return false, ErrDenied
	}
	a := Access{ClientRevision: in.ClientRevision, Subject: string(in.Subject), ClientID: string(in.ClientID), Audience: in.Audience, Scopes: in.Scopes}
	cl, err := l.externalClient(c, a.ClientID)
	if err != nil {
		return false, err
	}
	issued := false
	err = l.Store.Update(c, func(t Tx) error {
		issued = false
		now := l.now()
		bind, valid, e := l.bind(c, t, sessionRef, a, "", GrantTypeTokenExchange, cl)
		if e != nil || !valid {
			return e
		}
		bind.ID = in.GrantID
		exp := now.Add(ttl)
		if e = create(c, t, "g/"+grantRef, grant{
			Binding: bind,
			Ref:     sessionRef,
			Expires: exp,
			Used:    true,
		}); e != nil {
			return e
		}
		if e = enqueue(c, t, "g", grantRef, exp.Add(time.Second)); e != nil {
			return e
		}
		if e = create(c, t, "t/"+accessHash, token{Code: grantRef, Audience: in.Audience, Scopes: in.Scopes, Expires: exp}); e != nil {
			return e
		}
		if e = enqueue(c, t, "t", accessHash, exp.Add(time.Second)); e != nil {
			return e
		}
		if e = l.emit(c, t, EventTokenExchanged, accessHash, now); e != nil {
			return e
		}
		issued = true
		return nil
	})
	return issued && err == nil, err
}
