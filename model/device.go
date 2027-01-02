package model

import (
	"context"
	"crypto/rand"
	"strings"
	"time"
)

// GrantTypeDeviceCode is the RFC 8628 OAuth 2.0 Device Authorization Grant type.
const GrantTypeDeviceCode = "urn:ietf:params:oauth:grant-type:device_code"

const (
	defaultDeviceTTL       = 10 * time.Minute
	defaultDeviceInterval  = 5 * time.Second
	defaultDeviceAccessTTL = 599 * time.Second
	userCodeAlphabet       = "BCDFGHJKLMNPQRSTVWXZ"
	userCodeRawLen         = 8
)

// DeviceConfig enables the RFC 8628 Device Authorization Grant when non-nil on
// fosite.Config. When nil, device endpoints and grant type are disabled and
// omitted from discovery metadata.
type DeviceConfig struct {
	// AllowLookup runs before every host user-code attempt, including malformed codes.
	// Return an error to stop the lookup. The host supplies limiter keys via ctx.
	AllowLookup func(context.Context) error
	// VerificationURI is the fixed HTTPS URL of the host's device verification
	// page where the user enters the user_code.
	VerificationURI string
	// TTL is the lifetime of a pending device authorization request (default 10m).
	TTL time.Duration
	// Interval is the minimum polling interval enforced on the token endpoint (default 5s).
	Interval time.Duration
	// AccessTTL is the lifetime of access tokens issued via device flow (default 599s).
	AccessTTL time.Duration
}

// Lifetime returns the effective device authorization lifetime.
func (c *DeviceConfig) Lifetime() time.Duration {
	if c != nil && c.TTL > 0 {
		return c.TTL
	}
	return defaultDeviceTTL
}

// PollInterval returns the effective minimum polling interval.
func (c *DeviceConfig) PollInterval() time.Duration {
	if c != nil && c.Interval > 0 {
		return c.Interval
	}
	return defaultDeviceInterval
}

// TokenTTL returns the effective access token lifetime for device grants.
func (c *DeviceConfig) TokenTTL() time.Duration {
	if c != nil && c.AccessTTL > 0 {
		return c.AccessTTL
	}
	return defaultDeviceAccessTTL
}

// DeviceStatus represents the RFC 8628 polling state of a device request.
type DeviceStatus string

// DeviceRequestID pins an offer across a user-code confirmation.
type DeviceRequestID string

const (
	DevicePending      DeviceStatus = "authorization_pending"
	DeviceSlowDown     DeviceStatus = "slow_down"
	DeviceAccessDenied DeviceStatus = "access_denied"
	DeviceExpired      DeviceStatus = "expired_token"
	DeviceApproved     DeviceStatus = "approved"
)

// DeviceState is the read-only metadata returned to the host verification UI
// when looking up a user_code. It intentionally omits the device_code.
type DeviceState struct {
	// RequestID identifies this offer, even when the user code is reassigned.
	RequestID DeviceRequestID
	ClientID  ClientID
	Audience  string
	Scopes    []string
	ExpiresAt time.Time
	Status    DeviceStatus
}

// GenerateUserCode generates an RFC 8628 §6.1 unambiguous 8-character uppercase
// consonant user code formatted as "XXXX-XXXX" (over 25 billion combinations).
func GenerateUserCode() (string, error) {
	var raw [userCodeRawLen]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	var out [userCodeRawLen + 1]byte
	for i := 0; i < userCodeRawLen; i++ {
		ch := userCodeAlphabet[int(raw[i])%len(userCodeAlphabet)]
		if i < 4 {
			out[i] = ch
		} else {
			out[i+1] = ch
		}
	}
	out[4] = '-'
	return string(out[:]), nil
}

// NormalizeUserCode canonicalizes user-entered device codes by uppercasing and
// stripping spaces and hyphens. Returns "" if the result is not a valid 8-char
// code from the unambiguous alphabet.
func NormalizeUserCode(raw string) string {
	var b strings.Builder
	b.Grow(userCodeRawLen)
	for _, r := range raw {
		if r == '-' || r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			continue
		}
		if r >= 'a' && r <= 'z' {
			r -= 'a' - 'A'
		}
		if !strings.ContainsRune(userCodeAlphabet, r) {
			return ""
		}
		b.WriteRune(r)
		if b.Len() > userCodeRawLen {
			return ""
		}
	}
	if b.Len() != userCodeRawLen {
		return ""
	}
	return b.String()
}
