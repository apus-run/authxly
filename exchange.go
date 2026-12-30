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
	if h.Exchange == nil || h.Exchange.Allow == nil {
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
	if (req.ActorSubject != "" || req.ActorClientID != "") && !h.Exchange.AllowDelegation {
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

	dec, ok, err := h.Exchange.Allow(ctx, in)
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
		ttl = h.Exchange.TokenTTL()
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

// PublishExchange atomically commits an RFC 8693 exchanged access token bound
// to the current subject, optional source session, and requesting confidential
// client revision, using standard g/ and t/ keys so InspectToken, RevokeToken,
// RevokeGrant, RevokeSubject, and RevokeSession apply uniformly.
func (l Ledger) PublishExchange(c context.Context, grantRef, accessHash, sessionRef, clientID, subject, audience string, payload []byte, ttl time.Duration) (bool, error) {
	if grantRef == "" || accessHash == "" || clientID == "" || subject == "" || audience == "" || len(payload) == 0 || ttl <= 0 {
		return false, ErrDenied
	}
	issued := false
	err := Update(c, l.Store, func(t Tx) error {
		now := l.now()
		var sub subjectState
		if _, e := load(c, t.Get, "subject/"+subject, &sub); e != nil {
			return e
		}
		if sub.Disabled {
			return nil
		}
		if sessionRef != "" {
			b, e := blocked(c, t.Get, sessionRef)
			if e != nil || b {
				return e
			}
		}
		var v ClientView
		foundView, e := load(c, t.Get, "client/"+clientID, &v)
		if e != nil {
			return e
		}
		if foundView {
			if !v.Enabled || v.Public || !slices.Contains(v.Audiences, audience) {
				return nil
			}
		}
		exp := now.Add(ttl)
		bind := binding{
			Subject:         subject,
			Client:          clientID,
			SubjectRevision: sub.Revision,
			ClientRevision:  v.Revision,
		}
		if e = create(c, t, "g/"+grantRef, grant{
			Binding: bind,
			Ref:     sessionRef,
			Payload: slices.Clone(payload),
			Expires: exp,
			Used:    true,
		}); e != nil {
			return e
		}
		if e = enqueue(c, t, "g", grantRef, exp.Add(time.Second)); e != nil {
			return e
		}
		if e = create(c, t, "t/"+accessHash, token{Code: grantRef, Expires: exp}); e != nil {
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
