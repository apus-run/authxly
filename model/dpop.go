package model

import (
	"time"
)

const (
	defaultDPoPMaxAge = 60 * time.Second
	defaultDPoPSkew   = 5 * time.Second
)

// DPoPConfig controls RFC 9449 proof validation at the Fosite token endpoint.
// RequireDPoP requires a proof on the request. It does not bind access or
// refresh tokens to the proof key. Discovery omits DPoP support.
type DPoPConfig struct {
	// MaxAge is the maximum age of a DPoP proof iat claim (default 60s).
	MaxAge time.Duration
	// ClockSkew is the allowed future clock skew on iat (default 5s).
	ClockSkew time.Duration
	// RequireDPoP rejects token endpoint requests that omit a valid DPoP header.
	RequireDPoP bool
}

// ProofMaxAge returns the effective maximum age of a DPoP proof.
func (c *DPoPConfig) ProofMaxAge() time.Duration {
	if c != nil && c.MaxAge > 0 {
		return c.MaxAge
	}
	return defaultDPoPMaxAge
}

// Skew returns the effective clock skew allowance for DPoP proofs.
func (c *DPoPConfig) Skew() time.Duration {
	if c != nil && c.ClockSkew > 0 {
		return c.ClockSkew
	}
	return defaultDPoPSkew
}

func (c *DPoPConfig) Accepts(issued, now time.Time) bool {
	return !issued.After(now.Add(c.Skew())) && now.Before(issued.Add(c.ProofMaxAge()))
}

// DPoPVerifyInput contains the HTTP request context and options required to
// verify an RFC 9449 DPoP proof JWT.
type DPoPVerifyInput struct {
	Proof         string
	Method        string
	URI           string
	AccessToken   string
	ExpectedNonce string
	MaxAge        time.Duration
	ClockSkew     time.Duration
	Now           time.Time
}

// DPoPProof is the verified metadata extracted from a valid RFC 9449 proof.
type DPoPProof struct {
	Thumbprint string
	JTI        string
	Algorithm  string
	IssuedAt   time.Time
}

const (
	AlgRS256 = "RS256"
	AlgES256 = "ES256"
	AlgEdDSA = "EdDSA"
)
