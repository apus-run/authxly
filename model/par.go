package model

import (
	"time"
)

// PARRequestURIPrefix is the standard RFC 9126 §2.2 request_uri URN prefix.
const PARRequestURIPrefix = "urn:ietf:params:oauth:request_uri:"

const (
	defaultPARTTL = 60 * time.Second
	MaxPARTTL     = 10 * time.Minute
)

// PARConfig enables RFC 9126 Pushed Authorization Requests when non-nil on
// fosite.Config. When nil, the /par endpoint is disabled and omitted from
// discovery metadata.
type PARConfig struct {
	// TTL is the short lifetime of a pushed authorization request_uri
	// (default 60s, capped at 10m).
	TTL time.Duration
	// RequirePAR rejects direct GET /authorize requests without a valid PAR
	// request_uri and advertises require_pushed_authorization_requests=true
	// in discovery metadata.
	RequirePAR bool
}

// Lifetime returns the effective PAR request_uri lifetime, defaulting to 60s
// and capped at 10m.
func (c *PARConfig) Lifetime() time.Duration {
	if c == nil || c.TTL <= 0 {
		return defaultPARTTL
	}
	if c.TTL > MaxPARTTL {
		return MaxPARTTL
	}
	return c.TTL
}
