package resource

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// IntrospectorConfig configures an RFC 7662 online token introspector.
type IntrospectorConfig struct {
	// Endpoint is the required HTTPS RFC 7662 introspection endpoint URL.
	Endpoint string
	// ClientID and Secret authenticate the resource server via HTTP Basic auth.
	ClientID string
	Secret   string
	// Audience is the required expected audience for this resource server.
	// Tokens whose aud claim does not match Audience are rejected.
	Audience string
	// Issuer optionally pins the expected token issuer (iss claim).
	Issuer string
	// HTTPClient optionally overrides the HTTP client used for introspection calls.
	// Redirects are always disabled to avoid leaking credentials or tokens.
	HTTPClient *http.Client
	// Now optionally overrides the clock used for exp/nbf boundary checks.
	Now func() time.Time
	// ClockSkew optionally allows a small non-negative skew for exp/nbf checks.
	ClockSkew time.Duration
}

// Introspector validates opaque or JWT Bearer tokens against an RFC 7662
// introspection endpoint using HTTP Basic authentication.
type Introspector struct {
	endpoint  string
	basicUser string
	basicPass string
	audience  string
	issuer    string
	client    *http.Client
	now       func() time.Time
	skew      time.Duration
}

var _ Validator = (*Introspector)(nil)

// NewIntrospector validates cfg and returns a ready-to-use RFC 7662 Introspector.
func NewIntrospector(cfg IntrospectorConfig) (*Introspector, error) {
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("resource: introspection endpoint must be an HTTPS URL without query, fragment, or userinfo")
	}
	if cfg.ClientID == "" || cfg.Secret == "" {
		return nil, errors.New("resource: introspection ClientID and Secret are required")
	}
	if cfg.Audience == "" {
		return nil, errors.New("resource: expected Audience is required")
	}
	if cfg.ClockSkew < 0 {
		return nil, errors.New("resource: ClockSkew must be non-negative")
	}
	var hc http.Client
	if cfg.HTTPClient != nil {
		hc = *cfg.HTTPClient
	} else {
		hc.Timeout = 5 * time.Second
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Introspector{
		endpoint:  cfg.Endpoint,
		basicUser: url.QueryEscape(cfg.ClientID),
		basicPass: url.QueryEscape(cfg.Secret),
		audience:  cfg.Audience,
		issuer:    cfg.Issuer,
		client:    &hc,
		now:       nowFn,
		skew:      cfg.ClockSkew,
	}, nil
}

type introspectionResponse struct {
	Active    bool   `json:"active"`
	Scope     string `json:"scope"`
	ClientID  string `json:"client_id"`
	Subject   string `json:"sub"`
	Issuer    string `json:"iss"`
	Audience  any    `json:"aud"`
	TokenType string `json:"token_type"`
	Exp       int64  `json:"exp"`
	Nbf       int64  `json:"nbf"`
}

// Validate introspects token against the configured RFC 7662 endpoint.
// Network errors, non-200 responses, and malformed payloads return ErrUnavailable
// so callers fail closed with HTTP 503. Inactive, expired, wrong-audience,
// wrong-issuer, or non-Bearer tokens return ErrInvalidToken.
func (in *Introspector) Validate(ctx context.Context, token string) (Principal, error) {
	if token == "" {
		return Principal{}, ErrInvalidToken
	}
	if err := ctx.Err(); err != nil {
		return Principal{}, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	form := url.Values{
		"token":           {token},
		"token_type_hint": {"access_token"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, in.endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return Principal{}, fmt.Errorf("%w: build request", ErrUnavailable)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.SetBasicAuth(in.basicUser, in.basicPass)

	res, err := in.client.Do(req)
	if err != nil {
		return Principal{}, fmt.Errorf("%w: introspection request failed", ErrUnavailable)
	}
	defer res.Body.Close()

	body, err := io.ReadAll(io.LimitReader(res.Body, 64*1024+1))
	if err != nil || len(body) > 64*1024 {
		return Principal{}, fmt.Errorf("%w: invalid introspection response", ErrUnavailable)
	}
	if res.StatusCode != http.StatusOK {
		return Principal{}, fmt.Errorf("%w: introspection status %d", ErrUnavailable, res.StatusCode)
	}

	var parsed introspectionResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return Principal{}, fmt.Errorf("%w: decode introspection response", ErrUnavailable)
	}
	if !parsed.Active {
		return Principal{}, ErrInvalidToken
	}
	if parsed.TokenType != "" && !strings.EqualFold(parsed.TokenType, "Bearer") {
		return Principal{}, ErrInvalidToken
	}
	if in.issuer != "" && parsed.Issuer != in.issuer {
		return Principal{}, ErrInvalidToken
	}
	if !audienceMatches(parsed.Audience, in.audience) {
		return Principal{}, ErrInvalidToken
	}

	now := in.now()
	// Shift the clock before comparing integer NumericDates. This preserves
	// fractional skew without adding to an untrusted timestamp.
	if parsed.Exp <= 0 || now.Add(-in.skew).Unix() >= parsed.Exp {
		return Principal{}, ErrInvalidToken
	}
	if parsed.Nbf > 0 && now.Add(in.skew).Unix() < parsed.Nbf {
		return Principal{}, ErrInvalidToken
	}

	return Principal{
		Issuer:    parsed.Issuer,
		Subject:   parsed.Subject,
		ClientID:  parsed.ClientID,
		Audience:  in.audience,
		Scopes:    parseScopes(parsed.Scope),
		TokenType: parsed.TokenType,
		ExpiresAt: time.Unix(parsed.Exp, 0).UTC(),
	}, nil
}

func audienceMatches(raw any, want string) bool {
	switch v := raw.(type) {
	case string:
		return v == want
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}

func parseScopes(raw string) []string {
	if raw == "" {
		return nil
	}
	fields := strings.Fields(raw)
	out := make([]string, 0, len(fields))
	seen := make(map[string]struct{}, len(fields))
	for _, sc := range fields {
		if _, dup := seen[sc]; dup {
			continue
		}
		seen[sc] = struct{}{}
		out = append(out, sc)
	}
	return out
}
