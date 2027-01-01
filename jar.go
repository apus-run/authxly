package authxly

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/apus-run/authxly/internal/check"
	"github.com/apus-run/authxly/internal/interaction"
	"github.com/apus-run/authxly/internal/ledger"
)

const (
	defaultJARMaxLifetime = 5 * time.Minute
	defaultJARSkew        = 5 * time.Second
)

// ClientKeyLookup resolves the registered asymmetric public verification keys
// for a client (used by RFC 9101 JAR request object verification).
type ClientKeyLookup func(ctx context.Context, clientID string) ([]PublicKey, error)

// JARConfig enables RFC 9101 JWT-Secured Authorization Requests (JAR) when
// non-nil on fosite.Config. When nil, request_parameter_supported is omitted.
type JARConfig struct {
	// ClientKeys resolves registered public keys for the requesting client.
	ClientKeys ClientKeyLookup
	// RequireJAR rejects unsigned authorization requests that omit a signed
	// request object and advertises require_signed_request_object=true.
	RequireJAR bool
	// MaxLifetime caps the maximum validity window (exp - iat) of a request
	// object (default 5m).
	MaxLifetime time.Duration
	// ClockSkew is the allowed clock skew for nbf/iat checks (default 5s).
	ClockSkew time.Duration
}

// LifetimeLimit returns the effective maximum lifetime for a JAR request object.
func (c *JARConfig) LifetimeLimit() time.Duration {
	if c != nil && c.MaxLifetime > 0 {
		return c.MaxLifetime
	}
	return defaultJARMaxLifetime
}

// Skew returns the effective clock skew allowance for JAR verification.
func (c *JARConfig) Skew() time.Duration {
	if c != nil && c.ClockSkew > 0 {
		return c.ClockSkew
	}
	return defaultJARSkew
}

// JARVerifyInput contains the inputs required to verify an RFC 9101 signed
// authorization request object JWT.
type JARVerifyInput struct {
	RequestObject string
	ClientID      string
	Issuer        string
	Keys          []PublicKey
	MaxLifetime   time.Duration
	ClockSkew     time.Duration
	Now           time.Time
}

// VerifyRequestObject verifies an RFC 9101 signed request object JWT using only
// the Go standard library and returns the verified authorization parameters as
// url.Values. It enforces asymmetric algorithm whitelisting (ES256/EdDSA/RS256),
// client key signature verification, iss == ClientID, aud == Issuer, A26 exact
// exp boundary, nbf/iat skew, lifetime cap, and forbids nested request/request_uri.
func VerifyRequestObject(in JARVerifyInput) (url.Values, error) {
	if in.RequestObject == "" || in.ClientID == "" || in.Issuer == "" || len(in.Keys) == 0 {
		return nil, ErrDenied
	}
	parts := strings.Split(in.RequestObject, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, ErrDenied
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, ErrDenied
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, ErrDenied
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, ErrDenied
	}

	var hdr struct {
		Typ string `json:"typ"`
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, ErrDenied
	}
	if hdr.Typ != "" && !strings.EqualFold(hdr.Typ, "oauth-authz-req+jwt") && !strings.EqualFold(hdr.Typ, "JWT") {
		return nil, ErrDenied
	}
	switch hdr.Alg {
	case AlgES256, AlgEdDSA, AlgRS256:
	default:
		return nil, ErrDenied
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	verified := false
	for _, k := range in.Keys {
		if k.Public == nil || k.Algorithm != hdr.Alg {
			continue
		}
		if hdr.Kid != "" && k.ID != hdr.Kid {
			continue
		}
		if ledger.VerifySignature(hdr.Alg, k.Public, signingInput, sigBytes) {
			verified = true
			break
		}
	}
	if !verified {
		return nil, ErrDenied
	}

	var raw map[string]json.RawMessage
	// Decoding directly into a map would silently pick the last resource.
	dec := json.NewDecoder(bytes.NewReader(payloadBytes))
	if token, err := dec.Token(); err != nil || token != json.Delim('{') || !json.Valid(payloadBytes) {
		return nil, ErrDenied
	}
	raw = make(map[string]json.RawMessage)
	duplicateResource := false
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, ErrDenied
		}
		name, ok := key.(string)
		var value json.RawMessage
		if !ok || dec.Decode(&value) != nil {
			return nil, ErrDenied
		}
		if name == "resource" && raw[name] != nil {
			duplicateResource = true
		}
		raw[name] = value
	}
	if _, err := dec.Token(); err != nil {
		return nil, ErrDenied
	}
	// RFC 9101 §4: request and request_uri MUST NOT appear inside the request object.
	if _, hasReq := raw["request"]; hasReq {
		return nil, ErrDenied
	}
	if _, hasReqURI := raw["request_uri"]; hasReqURI {
		return nil, ErrDenied
	}

	strClaim := func(name string) (string, bool, error) {
		b, ok := raw[name]
		if !ok {
			return "", false, nil
		}
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return "", true, ErrDenied
		}
		return s, true, nil
	}
	int64Claim := func(name string) (int64, bool, error) {
		b, ok := raw[name]
		if !ok {
			return 0, false, nil
		}
		var n int64
		if err := json.Unmarshal(b, &n); err != nil {
			return 0, true, ErrDenied
		}
		return n, true, nil
	}

	iss, ok, err := strClaim("iss")
	if err != nil || !ok || iss != in.ClientID {
		return nil, ErrDenied
	}
	if !matchJARAudience(raw["aud"], in.Issuer) {
		return nil, ErrDenied
	}
	if innerClientID, present, err := strClaim("client_id"); err != nil || (present && innerClientID != in.ClientID) {
		return nil, ErrDenied
	}

	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	maxLife := in.MaxLifetime
	if maxLife <= 0 {
		maxLife = defaultJARMaxLifetime
	}
	skew := in.ClockSkew
	if skew <= 0 {
		skew = defaultJARSkew
	}

	expUnix, hasExp, err := int64Claim("exp")
	if err != nil || !hasExp || expUnix <= 0 {
		return nil, ErrDenied
	}
	exp := time.Unix(expUnix, 0)
	// A26 exact expiration boundary: now == exp is expired.
	if !now.Before(exp) {
		return nil, ErrDenied
	}
	if nbfUnix, hasNbf, err := int64Claim("nbf"); err != nil {
		return nil, ErrDenied
	} else if hasNbf && now.Add(skew).Before(time.Unix(nbfUnix, 0)) {
		return nil, ErrDenied
	}
	if iatUnix, hasIat, err := int64Claim("iat"); err != nil {
		return nil, ErrDenied
	} else if hasIat {
		iat := time.Unix(iatUnix, 0)
		if iat.After(now.Add(skew)) || exp.Sub(iat) > maxLife {
			return nil, ErrDenied
		}
	} else if exp.Sub(now) > maxLife+skew {
		return nil, ErrDenied
	}

	out := url.Values{}
	out.Set("client_id", in.ClientID)
	for _, k := range []string{"response_type", "redirect_uri", "scope", "state", "code_challenge", "code_challenge_method", "nonce", "prompt"} {
		val, present, err := strClaim(k)
		if err != nil {
			return nil, ErrDenied
		}
		if present {
			out.Set(k, val)
		}
	}
	if b, present := raw["max_age"]; present {
		// JAR accepts a JSON integer or its string form. Apply the same
		// limits as the authorization endpoint, including explicit zero.
		rawAge := string(b)
		if len(b) > 0 && b[0] == '"' {
			if err := json.Unmarshal(b, &rawAge); err != nil {
				return nil, ErrDenied
			}
		}
		age, err := interaction.ParseMaxAge(rawAge)
		if err != nil || age == nil {
			return nil, ErrDenied
		}
		out.Set("max_age", strconv.FormatInt(int64(*age/time.Second), 10))
	}
	if value, ok := raw["resource"]; ok {
		var target string
		if duplicateResource || json.Unmarshal(value, &target) != nil || !check.Resource(target) {
			return nil, errors.Join(ErrDenied, check.InvalidTarget)
		}
		out.Set("resource", target)
	}
	return out, nil
}

func matchJARAudience(raw json.RawMessage, issuer string) bool {
	if len(raw) == 0 {
		return false
	}
	var single string
	if json.Unmarshal(raw, &single) == nil {
		return single == issuer
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		for _, a := range many {
			if a == issuer {
				return true
			}
		}
	}
	return false
}
