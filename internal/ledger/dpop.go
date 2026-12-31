package ledger

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/url"
	"strings"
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

func (c *DPoPConfig) accepts(issued, now time.Time) bool {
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

// DPoPThumbprint computes the RFC 7638 SHA-256 JWK thumbprint (base64url
// without padding) for an *ecdsa.PublicKey (P-256), ed25519.PublicKey, or
// *rsa.PublicKey (>= 2048 bits).
func DPoPThumbprint(pub crypto.PublicKey) (string, error) {
	var canonical string
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k == nil || k.Curve != elliptic.P256() || k.X == nil || k.Y == nil {
			return "", ErrDenied
		}
		xb := make([]byte, 32)
		yb := make([]byte, 32)
		k.X.FillBytes(xb)
		k.Y.FillBytes(yb)
		x := base64.RawURLEncoding.EncodeToString(xb)
		y := base64.RawURLEncoding.EncodeToString(yb)
		canonical = `{"crv":"P-256","kty":"EC","x":"` + x + `","y":"` + y + `"}`
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return "", ErrDenied
		}
		x := base64.RawURLEncoding.EncodeToString(k)
		canonical = `{"crv":"Ed25519","kty":"OKP","x":"` + x + `"}`
	case *rsa.PublicKey:
		if k == nil || k.N == nil || k.N.BitLen() < 2048 || k.E <= 1 {
			return "", ErrDenied
		}
		n := base64.RawURLEncoding.EncodeToString(k.N.Bytes())
		e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes())
		canonical = `{"e":"` + e + `","kty":"RSA","n":"` + n + `"}`
	default:
		return "", ErrDenied
	}
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// VerifyDPoPProof validates an RFC 9449 DPoP proof JWT using only the Go
// standard library: typ=dpop+jwt, asymmetric alg whitelist (ES256/EdDSA/RS256),
// public-only embedded JWK, cryptographic signature, htm/htu/jti/iat bounds,
// optional ath access token hash binding, and optional nonce binding.
func VerifyDPoPProof(in DPoPVerifyInput) (DPoPProof, error) {
	if in.Proof == "" || in.Method == "" || in.URI == "" {
		return DPoPProof{}, ErrDenied
	}
	parts := strings.Split(in.Proof, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return DPoPProof{}, ErrDenied
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return DPoPProof{}, ErrDenied
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return DPoPProof{}, ErrDenied
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return DPoPProof{}, ErrDenied
	}

	var hdr struct {
		Typ string                     `json:"typ"`
		Alg string                     `json:"alg"`
		JWK map[string]json.RawMessage `json:"jwk"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return DPoPProof{}, ErrDenied
	}
	if !strings.EqualFold(hdr.Typ, "dpop+jwt") || len(hdr.JWK) == 0 {
		return DPoPProof{}, ErrDenied
	}
	// RFC 9449 §4.2: embedded JWK MUST NOT contain any private key parameters.
	for _, privKey := range []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"} {
		if _, exists := hdr.JWK[privKey]; exists {
			return DPoPProof{}, ErrDenied
		}
	}

	pub, err := parseDPoPPublicJWK(hdr.Alg, hdr.JWK)
	if err != nil {
		return DPoPProof{}, ErrDenied
	}
	signingInput := []byte(parts[0] + "." + parts[1])
	if !VerifySignature(hdr.Alg, pub, signingInput, sigBytes) {
		return DPoPProof{}, ErrDenied
	}
	jkt, err := DPoPThumbprint(pub)
	if err != nil {
		return DPoPProof{}, ErrDenied
	}

	var claims struct {
		JTI   string `json:"jti"`
		HTM   string `json:"htm"`
		HTU   string `json:"htu"`
		IAT   int64  `json:"iat"`
		ATH   string `json:"ath"`
		Nonce string `json:"nonce"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return DPoPProof{}, ErrDenied
	}
	if claims.JTI == "" || claims.HTM != in.Method || claims.IAT <= 0 {
		return DPoPProof{}, ErrDenied
	}
	if !matchDPoPURI(claims.HTU, in.URI) {
		return DPoPProof{}, ErrDenied
	}

	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	window := DPoPConfig{MaxAge: in.MaxAge, ClockSkew: in.ClockSkew}
	iat := time.Unix(claims.IAT, 0)
	if !window.accepts(iat, now) {
		return DPoPProof{}, ErrDenied
	}

	if in.AccessToken != "" {
		sum := sha256.Sum256([]byte(in.AccessToken))
		expectedATH := base64.RawURLEncoding.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(claims.ATH), []byte(expectedATH)) != 1 {
			return DPoPProof{}, ErrDenied
		}
	}
	if in.ExpectedNonce != "" {
		if subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(in.ExpectedNonce)) != 1 {
			return DPoPProof{}, ErrDenied
		}
	}

	return DPoPProof{
		Thumbprint: jkt,
		JTI:        claims.JTI,
		Algorithm:  hdr.Alg,
		IssuedAt:   iat,
	}, nil
}

func parseDPoPPublicJWK(alg string, raw map[string]json.RawMessage) (crypto.PublicKey, error) {
	strField := func(name string) (string, bool) {
		b, ok := raw[name]
		if !ok {
			return "", false
		}
		var s string
		if json.Unmarshal(b, &s) != nil || s == "" {
			return "", false
		}
		return s, true
	}
	kty, ok := strField("kty")
	if !ok {
		return nil, ErrDenied
	}
	switch alg {
	case AlgES256:
		crv, ok := strField("crv")
		if !ok || kty != "EC" || crv != "P-256" {
			return nil, ErrDenied
		}
		xs, ok1 := strField("x")
		ys, ok2 := strField("y")
		if !ok1 || !ok2 {
			return nil, ErrDenied
		}
		xb, err1 := base64.RawURLEncoding.DecodeString(xs)
		yb, err2 := base64.RawURLEncoding.DecodeString(ys)
		if err1 != nil || err2 != nil || len(xb) != 32 || len(yb) != 32 {
			return nil, ErrDenied
		}
		x := new(big.Int).SetBytes(xb)
		y := new(big.Int).SetBytes(yb)
		if !elliptic.P256().IsOnCurve(x, y) {
			return nil, ErrDenied
		}
		return &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, nil
	case AlgEdDSA:
		crv, ok := strField("crv")
		if !ok || kty != "OKP" || crv != "Ed25519" {
			return nil, ErrDenied
		}
		xs, ok := strField("x")
		if !ok {
			return nil, ErrDenied
		}
		xb, err := base64.RawURLEncoding.DecodeString(xs)
		if err != nil || len(xb) != ed25519.PublicKeySize {
			return nil, ErrDenied
		}
		return ed25519.PublicKey(xb), nil
	case AlgRS256:
		if kty != "RSA" {
			return nil, ErrDenied
		}
		ns, ok1 := strField("n")
		es, ok2 := strField("e")
		if !ok1 || !ok2 {
			return nil, ErrDenied
		}
		nb, err1 := base64.RawURLEncoding.DecodeString(ns)
		eb, err2 := base64.RawURLEncoding.DecodeString(es)
		if err1 != nil || err2 != nil || len(nb) == 0 || len(eb) == 0 || len(eb) > 8 {
			return nil, ErrDenied
		}
		n := new(big.Int).SetBytes(nb)
		e := new(big.Int).SetBytes(eb)
		if n.BitLen() < 2048 || !e.IsInt64() || e.Int64() <= 1 {
			return nil, ErrDenied
		}
		return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
	default:
		return nil, ErrDenied
	}
}

func VerifySignature(alg string, pub crypto.PublicKey, signingInput, sig []byte) bool {
	switch alg {
	case AlgES256:
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok || len(sig) != 64 {
			return false
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		h := sha256.Sum256(signingInput)
		return ecdsa.Verify(ecPub, h[:], r, s)
	case AlgEdDSA:
		edPub, ok := pub.(ed25519.PublicKey)
		if !ok || len(sig) != ed25519.SignatureSize {
			return false
		}
		return ed25519.Verify(edPub, signingInput, sig)
	case AlgRS256:
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return false
		}
		h := sha256.Sum256(signingInput)
		return rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, h[:], sig) == nil
	default:
		return false
	}
}

func matchDPoPURI(got, want string) bool {
	ug, err1 := url.Parse(got)
	uw, err2 := url.Parse(want)
	if err1 != nil || err2 != nil {
		return false
	}
	if ug.RawQuery != "" || ug.Fragment != "" || ug.User != nil {
		return false
	}
	if ug.Scheme == "" || ug.Host == "" || uw.Scheme == "" || uw.Host == "" {
		return false
	}
	return strings.EqualFold(ug.Scheme, uw.Scheme) &&
		strings.EqualFold(ug.Host, uw.Host) &&
		ug.EscapedPath() == uw.EscapedPath()
}

type dpopReplayRecord struct {
	Expires time.Time
}

// ConsumeDPoP verifies an RFC 9449 DPoP proof and atomically records its
// (jkt, jti) pair in Store to prevent replay within the proof validity window.
func (l Ledger) ConsumeDPoP(c context.Context, in DPoPVerifyInput) (DPoPProof, error) {
	now := l.now
	if fixed := in.Now; !fixed.IsZero() {
		now = func() time.Time { return fixed }
	}
	in.Now = now()
	proof, err := VerifyDPoPProof(in)
	if err != nil {
		return DPoPProof{}, err
	}
	window := DPoPConfig{MaxAge: in.MaxAge, ClockSkew: in.ClockSkew}
	sum := sha256.Sum256([]byte(proof.Thumbprint + "\x00" + proof.JTI))
	keyHash := hex.EncodeToString(sum[:])

	err = l.Store.Update(c, func(t Tx) error {
		at := now()
		if !window.accepts(proof.IssuedAt, at) {
			return ErrDenied
		}
		exp := at.Add(window.ProofMaxAge() + window.Skew())
		if e := create(c, t, "dpop/"+keyHash, dpopReplayRecord{Expires: exp}); e != nil {
			if errors.Is(e, ErrDuplicate) {
				return ErrDenied
			}
			return e
		}
		return enqueue(c, t, "dpop", keyHash, exp)
	})
	if err != nil {
		return DPoPProof{}, err
	}
	return proof, nil
}

const (
	AlgRS256 = "RS256"
	AlgES256 = "ES256"
	AlgEdDSA = "EdDSA"
)
