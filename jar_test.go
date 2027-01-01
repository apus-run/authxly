package authxly_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
)

func signTestJAR(t *testing.T, priv *ecdsa.PrivateKey, typ, alg, kid string, claims any) string {
	t.Helper()
	hdr := map[string]any{"alg": alg}
	if typ != "" {
		hdr["typ"] = typ
	}
	if kid != "" {
		hdr["kid"] = kid
	}
	hdrJSON, err := json.Marshal(hdr)
	if err != nil {
		t.Fatalf("marshal jar header: %v", err)
	}
	payJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal jar payload: %v", err)
	}
	input := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(payJSON)
	if alg == "none" {
		return input + ".sig"
	}
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("ecdsa.Sign: %v", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestVerifyRequestObjectJAR(t *testing.T) {
	now := time.Date(2026, 12, 28, 15, 0, 0, 0, time.UTC)
	issuer := "https://" + "id.example.org"
	redirect := "https://" + "rp.example.org/cb"

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	keys := []ax.PublicKey{{
		ID:        "client-k1",
		Algorithm: ax.AlgES256,
		Public:    &priv.PublicKey,
	}}

	for _, tc := range []struct {
		age  any
		want string
	}{
		{"0", "0"}, {300, "300"}, {"300", "300"}, {int64(1) << 32, "4294967296"},
		{nil, ""}, {"", ""}, {"-1", ""}, {-1, ""}, {1.2, ""}, {"2.5", ""}, {" 5", ""}, {"+1", ""}, {"4294967297", ""}, {int64(1)<<32 + 1, ""},
	} {
		raw := signTestJAR(t, priv, "oauth-authz-req+jwt", ax.AlgES256, "client-k1", map[string]any{
			"iss": "web-1", "client_id": "web-1", "aud": issuer, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "max_age": tc.age,
		})
		got, err := ax.VerifyRequestObject(ax.JARVerifyInput{RequestObject: raw, ClientID: "web-1", Issuer: issuer, Keys: keys, Now: now})
		if tc.want == "" {
			if !errors.Is(err, ax.ErrDenied) || got != nil {
				t.Errorf("invalid max_age %#v accepted", tc.age)
			}
		} else if err != nil || got.Get("max_age") != tc.want {
			t.Errorf("max_age %#v: %v %v", tc.age, got, err)
		}
	}

	// JSON object decoding must not silently choose one of two targets,
	// even if both strings are individually valid absolute URIs.
	duplicate := json.RawMessage(fmt.Sprintf(`{"iss":"web-1","aud":%q,"exp":%d,"resource":"urn:a","resource":"urn:b"}`, issuer, now.Add(time.Minute).Unix()))
	raw := signTestJAR(t, priv, "oauth-authz-req+jwt", ax.AlgES256, "client-k1", duplicate)
	if _, err := ax.VerifyRequestObject(ax.JARVerifyInput{RequestObject: raw, ClientID: "web-1", Issuer: issuer, Keys: keys, Now: now}); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("duplicate resource: %v", err)
	}

	validJWT := signTestJAR(t, priv, "oauth-authz-req+jwt", ax.AlgES256, "client-k1", map[string]any{
		"iss":                   "web-1",
		"aud":                   issuer,
		"client_id":             "web-1",
		"response_type":         "code",
		"redirect_uri":          redirect,
		"scope":                 "openid profile",
		"state":                 "st-1",
		"nonce":                 "nc-1",
		"code_challenge":        "ch-1",
		"code_challenge_method": "S256",
		"max_age":               300,
		"iat":                   now.Unix(),
		"exp":                   now.Add(2 * time.Minute).Unix(),
	})

	vals, err := ax.VerifyRequestObject(ax.JARVerifyInput{
		RequestObject: validJWT,
		ClientID:      "web-1",
		Issuer:        issuer,
		Keys:          keys,
		Now:           now,
	})
	if err != nil {
		t.Fatalf("VerifyRequestObject valid failed: %v", err)
	}
	if vals.Get("client_id") != "web-1" || vals.Get("scope") != "openid profile" || vals.Get("max_age") != "300" || vals.Get("state") != "st-1" {
		t.Fatalf("unexpected verified params: %v", vals)
	}

	// alg=none must be rejected.
	noneJWT := signTestJAR(t, priv, "oauth-authz-req+jwt", "none", "client-k1", map[string]any{
		"iss": "web-1", "aud": issuer, "exp": now.Add(time.Minute).Unix(),
	})
	if _, err := ax.VerifyRequestObject(ax.JARVerifyInput{
		RequestObject: noneJWT, ClientID: "web-1", Issuer: issuer, Keys: keys, Now: now,
	}); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("alg=none must fail with ErrDenied, got %v", err)
	}

	// Nested request claim inside JWT must be rejected (RFC 9101 §4).
	nestedJWT := signTestJAR(t, priv, "oauth-authz-req+jwt", ax.AlgES256, "client-k1", map[string]any{
		"iss":     "web-1",
		"aud":     issuer,
		"request": "nested.jwt.here",
		"iat":     now.Unix(),
		"exp":     now.Add(time.Minute).Unix(),
	})
	if _, err := ax.VerifyRequestObject(ax.JARVerifyInput{
		RequestObject: nestedJWT, ClientID: "web-1", Issuer: issuer, Keys: keys, Now: now,
	}); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("nested request claim must be rejected, got %v", err)
	}

	// Mismatched iss vs outer client_id must be rejected.
	if _, err := ax.VerifyRequestObject(ax.JARVerifyInput{
		RequestObject: validJWT, ClientID: "other-client", Issuer: issuer, Keys: keys, Now: now,
	}); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("mismatched ClientID must be rejected, got %v", err)
	}

	// A26 exact exp boundary: at now == exp, request object is expired.
	if _, err := ax.VerifyRequestObject(ax.JARVerifyInput{
		RequestObject: validJWT, ClientID: "web-1", Issuer: issuer, Keys: keys, Now: now.Add(2 * time.Minute),
	}); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("expected JAR expired at exact exp boundary, got %v", err)
	}

	// Lifetime exceeding MaxLifetime must be rejected.
	longJWT := signTestJAR(t, priv, "oauth-authz-req+jwt", ax.AlgES256, "client-k1", map[string]any{
		"iss": "web-1",
		"aud": issuer,
		"iat": now.Unix(),
		"exp": now.Add(30 * time.Minute).Unix(),
	})
	if _, err := ax.VerifyRequestObject(ax.JARVerifyInput{
		RequestObject: longJWT, ClientID: "web-1", Issuer: issuer, Keys: keys, Now: now,
	}); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("excessive JAR lifetime must be rejected, got %v", err)
	}
}
