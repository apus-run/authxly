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

	"github.com/apus-run/authxly/internal/check"
	"github.com/apus-run/authxly/model"
	"github.com/apus-run/authxly/store"
)

// DPoPThumbprint computes the RFC 7638 SHA-256 JWK thumbprint (base64url
// without padding) for an *ecdsa.PublicKey (P-256), ed25519.PublicKey, or
// *rsa.PublicKey (>= 2048 bits).
func DPoPThumbprint(pub crypto.PublicKey) (string, error) {
	var canonical string
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k == nil || k.Curve != elliptic.P256() || k.X == nil || k.Y == nil {
			return "", model.ErrDenied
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
			return "", model.ErrDenied
		}
		x := base64.RawURLEncoding.EncodeToString(k)
		canonical = `{"crv":"Ed25519","kty":"OKP","x":"` + x + `"}`
	case *rsa.PublicKey:
		if k == nil || !check.RSA(k.N, int64(k.E)) {
			return "", model.ErrDenied
		}
		n := base64.RawURLEncoding.EncodeToString(k.N.Bytes())
		e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes())
		canonical = `{"e":"` + e + `","kty":"RSA","n":"` + n + `"}`
	default:
		return "", model.ErrDenied
	}
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// VerifyDPoPProof validates an RFC 9449 DPoP proof JWT using only the Go
// standard library: typ=dpop+jwt, asymmetric alg whitelist (ES256/EdDSA/RS256),
// public-only embedded JWK, cryptographic signature, htm/htu/jti/iat bounds,
// optional ath access token hash binding, and optional nonce binding.
func VerifyDPoPProof(in model.DPoPVerifyInput) (model.DPoPProof, error) {
	if in.Proof == "" || in.Method == "" || in.URI == "" {
		return model.DPoPProof{}, model.ErrDenied
	}
	parts := strings.Split(in.Proof, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return model.DPoPProof{}, model.ErrDenied
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return model.DPoPProof{}, model.ErrDenied
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return model.DPoPProof{}, model.ErrDenied
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return model.DPoPProof{}, model.ErrDenied
	}

	var hdr struct {
		Typ string                     `json:"typ"`
		Alg string                     `json:"alg"`
		JWK map[string]json.RawMessage `json:"jwk"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return model.DPoPProof{}, model.ErrDenied
	}
	if !strings.EqualFold(hdr.Typ, "dpop+jwt") || len(hdr.JWK) == 0 {
		return model.DPoPProof{}, model.ErrDenied
	}
	// RFC 9449 §4.2: embedded JWK MUST NOT contain any private key parameters.
	for _, privKey := range []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"} {
		if _, exists := hdr.JWK[privKey]; exists {
			return model.DPoPProof{}, model.ErrDenied
		}
	}

	pub, err := parseDPoPPublicJWK(hdr.Alg, hdr.JWK)
	if err != nil {
		return model.DPoPProof{}, model.ErrDenied
	}
	signingInput := []byte(parts[0] + "." + parts[1])
	if !VerifySignature(hdr.Alg, pub, signingInput, sigBytes) {
		return model.DPoPProof{}, model.ErrDenied
	}
	jkt, err := DPoPThumbprint(pub)
	if err != nil {
		return model.DPoPProof{}, model.ErrDenied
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
		return model.DPoPProof{}, model.ErrDenied
	}
	if claims.JTI == "" || claims.HTM != in.Method || claims.IAT <= 0 {
		return model.DPoPProof{}, model.ErrDenied
	}
	if !matchDPoPURI(claims.HTU, in.URI) {
		return model.DPoPProof{}, model.ErrDenied
	}

	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	window := model.DPoPConfig{MaxAge: in.MaxAge, ClockSkew: in.ClockSkew}
	iat := time.Unix(claims.IAT, 0)
	if !window.Accepts(iat, now) {
		return model.DPoPProof{}, model.ErrDenied
	}

	if in.AccessToken != "" {
		sum := sha256.Sum256([]byte(in.AccessToken))
		expectedATH := base64.RawURLEncoding.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(claims.ATH), []byte(expectedATH)) != 1 {
			return model.DPoPProof{}, model.ErrDenied
		}
	}
	if in.ExpectedNonce != "" {
		if subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(in.ExpectedNonce)) != 1 {
			return model.DPoPProof{}, model.ErrDenied
		}
	}

	return model.DPoPProof{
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
		return nil, model.ErrDenied
	}
	switch alg {
	case model.AlgES256:
		crv, ok := strField("crv")
		if !ok || kty != "EC" || crv != "P-256" {
			return nil, model.ErrDenied
		}
		xs, ok1 := strField("x")
		ys, ok2 := strField("y")
		if !ok1 || !ok2 {
			return nil, model.ErrDenied
		}
		xb, err1 := base64.RawURLEncoding.DecodeString(xs)
		yb, err2 := base64.RawURLEncoding.DecodeString(ys)
		if err1 != nil || err2 != nil || len(xb) != 32 || len(yb) != 32 {
			return nil, model.ErrDenied
		}
		x := new(big.Int).SetBytes(xb)
		y := new(big.Int).SetBytes(yb)
		if !elliptic.P256().IsOnCurve(x, y) {
			return nil, model.ErrDenied
		}
		return &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, nil
	case model.AlgEdDSA:
		crv, ok := strField("crv")
		if !ok || kty != "OKP" || crv != "Ed25519" {
			return nil, model.ErrDenied
		}
		xs, ok := strField("x")
		if !ok {
			return nil, model.ErrDenied
		}
		xb, err := base64.RawURLEncoding.DecodeString(xs)
		if err != nil || len(xb) != ed25519.PublicKeySize {
			return nil, model.ErrDenied
		}
		return ed25519.PublicKey(xb), nil
	case model.AlgRS256:
		if kty != "RSA" {
			return nil, model.ErrDenied
		}
		ns, ok1 := strField("n")
		es, ok2 := strField("e")
		if !ok1 || !ok2 {
			return nil, model.ErrDenied
		}
		nb, err1 := base64.RawURLEncoding.DecodeString(ns)
		eb, err2 := base64.RawURLEncoding.DecodeString(es)
		if err1 != nil || err2 != nil || len(nb) == 0 || len(eb) == 0 || len(eb) > 8 {
			return nil, model.ErrDenied
		}
		n := new(big.Int).SetBytes(nb)
		e := new(big.Int).SetBytes(eb)
		if !e.IsInt64() || !check.RSA(n, e.Int64()) {
			return nil, model.ErrDenied
		}
		return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
	default:
		return nil, model.ErrDenied
	}
}

func VerifySignature(alg string, pub crypto.PublicKey, signingInput, sig []byte) bool {
	switch alg {
	case model.AlgES256:
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok || len(sig) != 64 {
			return false
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		h := sha256.Sum256(signingInput)
		return ecdsa.Verify(ecPub, h[:], r, s)
	case model.AlgEdDSA:
		edPub, ok := pub.(ed25519.PublicKey)
		if !ok || len(sig) != ed25519.SignatureSize {
			return false
		}
		return ed25519.Verify(edPub, signingInput, sig)
	case model.AlgRS256:
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok || rsaPub == nil || !check.RSA(rsaPub.N, int64(rsaPub.E)) {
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
func (l Ledger) ConsumeDPoP(c context.Context, in model.DPoPVerifyInput) (model.DPoPProof, error) {
	now := l.now
	if fixed := in.Now; !fixed.IsZero() {
		now = func() time.Time { return fixed }
	}
	in.Now = now()
	proof, err := VerifyDPoPProof(in)
	if err != nil {
		return model.DPoPProof{}, err
	}
	window := model.DPoPConfig{MaxAge: in.MaxAge, ClockSkew: in.ClockSkew}
	sum := sha256.Sum256([]byte(proof.Thumbprint + "\x00" + proof.JTI))
	keyHash := hex.EncodeToString(sum[:])

	err = l.Store.Update(c, func(t store.Tx) error {
		at := now()
		if !window.Accepts(proof.IssuedAt, at) {
			return model.ErrDenied
		}
		exp := at.Add(window.ProofMaxAge() + window.Skew())
		if e := create(c, t, "dpop/"+keyHash, dpopReplayRecord{Expires: exp}); e != nil {
			if errors.Is(e, model.ErrDuplicate) {
				return model.ErrDenied
			}
			return e
		}
		return enqueue(c, t, "dpop", keyHash, exp)
	})
	if err != nil {
		return model.DPoPProof{}, err
	}
	return proof, nil
}
