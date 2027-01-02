package authxly_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/storage/memory"
	"github.com/apus-run/authxly/storetest"
)

func signTestDPoP(t *testing.T, priv any, typ, alg string, jwk map[string]any, claims map[string]any) string {
	t.Helper()
	hdrJSON, err := json.Marshal(map[string]any{
		"typ": typ,
		"alg": alg,
		"jwk": jwk,
	})
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	payJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	hEnc := base64.RawURLEncoding.EncodeToString(hdrJSON)
	pEnc := base64.RawURLEncoding.EncodeToString(payJSON)
	input := hEnc + "." + pEnc

	var sig []byte
	switch k := priv.(type) {
	case *ecdsa.PrivateKey:
		digest := sha256.Sum256([]byte(input))
		r, s, err := ecdsa.Sign(rand.Reader, k, digest[:])
		if err != nil {
			t.Fatalf("ecdsa.Sign: %v", err)
		}
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
	case ed25519.PrivateKey:
		sig = ed25519.Sign(k, []byte(input))
	default:
		t.Fatalf("unsupported test key %T", priv)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func ecJWK(pub *ecdsa.PublicKey) map[string]any {
	xb := make([]byte, 32)
	yb := make([]byte, 32)
	pub.X.FillBytes(xb)
	pub.Y.FillBytes(yb)
	return map[string]any{
		"kty": "EC",
		"crv": "P-256",
		"x":   base64.RawURLEncoding.EncodeToString(xb),
		"y":   base64.RawURLEncoding.EncodeToString(yb),
	}
}

func TestDPoPProofVerificationAndReplayProtection(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 14, 0, 0, 0, time.UTC)
	tokenURI := "https://" + "id.example.org/token"

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	wantJKT, err := ax.DPoPThumbprint(&ecKey.PublicKey)
	if err != nil {
		t.Fatalf("DPoPThumbprint: %v", err)
	}

	// Valid ES256 proof with ath binding.
	tok := "opaque-access-token-123"
	athSum := sha256.Sum256([]byte(tok))
	ath := base64.RawURLEncoding.EncodeToString(athSum[:])
	validProof := signTestDPoP(t, ecKey, "dpop+jwt", ax.AlgES256, ecJWK(&ecKey.PublicKey), map[string]any{
		"jti":   "jti-1",
		"htm":   "POST",
		"htu":   tokenURI,
		"iat":   now.Unix(),
		"ath":   ath,
		"nonce": "srv-nonce-1",
	})

	l := ledger.Ledger{
		Store:  memory.New(),
		Issuer: "https://" + "id.example.org",
		Now:    func() time.Time { return now },
	}
	in := ax.DPoPVerifyInput{
		Proof:         validProof,
		Method:        "POST",
		URI:           tokenURI,
		AccessToken:   tok,
		ExpectedNonce: "srv-nonce-1",
	}
	t.Run("expired-on-retry", func(t *testing.T) {
		at := now
		retry := ledger.Ledger{Store: storetest.RetryOnce(memory.New(), func() error { at = at.Add(time.Minute); return nil }), Now: func() time.Time { return at }}
		request := in
		request.MaxAge = time.Minute
		if got, err := retry.ConsumeDPoP(ctx, request); !ax.IsDenied(err) || got.JTI != "" {
			t.Fatalf("expired proof accepted on retry: %v", err)
		}
	})
	got, err := l.ConsumeDPoP(ctx, in)
	if err != nil {
		t.Fatalf("ConsumeDPoP valid proof failed: %v", err)
	}
	if got.Thumbprint != wantJKT || got.JTI != "jti-1" || got.Algorithm != ax.AlgES256 {
		t.Fatalf("unexpected DPoPProof: %+v", got)
	}

	// Replaying the exact same proof must fail closed with ErrDenied.
	if _, err := l.ConsumeDPoP(ctx, in); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("replayed DPoP proof must return ErrDenied, got %v", err)
	}

	// Wrong ath binding must fail.
	badATH := in
	badATH.AccessToken = "different-token"
	if _, err := ax.VerifyDPoPProof(badATH); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("mismatched ath must return ErrDenied, got %v", err)
	}

	// Embedded private JWK parameter ("d") must be rejected per RFC 9449 §4.2.
	privJWK := ecJWK(&ecKey.PublicKey)
	privJWK["d"] = "c2VjcmV0"
	privProof := signTestDPoP(t, ecKey, "dpop+jwt", ax.AlgES256, privJWK, map[string]any{
		"jti": "jti-priv",
		"htm": "POST",
		"htu": tokenURI,
		"iat": now.Unix(),
	})
	if _, err := ax.VerifyDPoPProof(ax.DPoPVerifyInput{
		Proof:  privProof,
		Method: "POST",
		URI:    tokenURI,
		Now:    now,
	}); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("embedded private JWK must be rejected, got %v", err)
	}

	// htu with query string must be rejected.
	queryProof := signTestDPoP(t, ecKey, "dpop+jwt", ax.AlgES256, ecJWK(&ecKey.PublicKey), map[string]any{
		"jti": "jti-q",
		"htm": "POST",
		"htu": tokenURI + "?foo=bar",
		"iat": now.Unix(),
	})
	if _, err := ax.VerifyDPoPProof(ax.DPoPVerifyInput{
		Proof:  queryProof,
		Method: "POST",
		URI:    tokenURI,
		Now:    now,
	}); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("htu with query string must be rejected, got %v", err)
	}

	// EdDSA proof also verifies and computes RFC 7638 thumbprint.
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	edJKT, err := ax.DPoPThumbprint(edPub)
	if err != nil {
		t.Fatalf("DPoPThumbprint ed25519: %v", err)
	}
	edProof := signTestDPoP(t, edPriv, "dpop+jwt", ax.AlgEdDSA, map[string]any{
		"kty": "OKP",
		"crv": "Ed25519",
		"x":   base64.RawURLEncoding.EncodeToString(edPub),
	}, map[string]any{
		"jti": "jti-ed-1",
		"htm": "GET",
		"htu": tokenURI,
		"iat": now.Unix(),
	})
	edGot, err := ax.VerifyDPoPProof(ax.DPoPVerifyInput{
		Proof:  edProof,
		Method: "GET",
		URI:    tokenURI,
		Now:    now,
	})
	if err != nil || edGot.Thumbprint != edJKT {
		t.Fatalf("EdDSA DPoP failed: got=%+v err=%v", edGot, err)
	}

	// A26 exact age boundary: at now == iat + maxAge, proof is expired.
	if _, err := ax.VerifyDPoPProof(ax.DPoPVerifyInput{
		Proof:  edProof,
		Method: "GET",
		URI:    tokenURI,
		MaxAge: 60 * time.Second,
		Now:    now.Add(60 * time.Second),
	}); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("expected DPoP proof expired at exact maxAge boundary, got %v", err)
	}

	// Cleanup reclaims expired replay records.
	now = now.Add(2 * time.Minute)
	removed, err := l.Cleanup(ctx, 100)
	if err != nil || removed == 0 {
		t.Fatalf("Cleanup should reclaim expired dpop replay record: removed=%d err=%v", removed, err)
	}
}
