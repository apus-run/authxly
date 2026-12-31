package authxly

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"math/big"
)

// SignFunc receives a SHA-256 digest for RS256 and ES256 or the unmodified
// message for EdDSA. Return a PKCS#1 v1.5, ASN.1 DER ECDSA or Ed25519 signature,
// respectively. Bind the callback to the same immutable key version as pub.
type SignFunc func(ctx context.Context, input []byte, opts crypto.SignerOpts) ([]byte, error)

type remoteKey struct {
	pub  PublicKey
	sign SignFunc
}

// NewRemoteKey pairs published key material with a context-aware KMS operation.
// The callback must honor cancellation. No private key is required locally.
func NewRemoteKey(pub PublicKey, sign SignFunc) (SigningKey, error) {
	if sign == nil {
		return SigningKey{}, ErrInvalid
	}
	if err := pub.Validate(); err != nil {
		return SigningKey{}, ErrInvalid
	}
	return SigningKey{ID: pub.ID, Algorithm: pub.Algorithm, remote: &remoteKey{pub, sign}}, nil
}

// Sign signs a JWS signing input, verifies the result with the published key
// and returns the signature in JOSE format. No automatic retries are made.
func (k SigningKey) Sign(ctx context.Context, input []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := k.Validate(); err != nil {
		return nil, err
	}
	pub := k.PublicKey().Public
	opts := crypto.Hash(0)
	message := input
	if k.Algorithm != AlgEdDSA {
		sum := sha256.Sum256(input)
		opts = crypto.SHA256
		message = sum[:]
	}
	var signature []byte
	var err error
	if k.remote != nil {
		signature, err = k.remote.sign(ctx, append([]byte(nil), message...), opts)
	} else {
		signature, err = k.Signer.Sign(rand.Reader, append([]byte(nil), message...), opts)
	}
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if err != nil {
		return nil, err
	}
	switch p := pub.(type) {
	case *rsa.PublicKey:
		if rsa.VerifyPKCS1v15(p, opts, message, signature) == nil {
			return signature, nil
		}
	case *ecdsa.PublicKey:
		if ecdsa.VerifyASN1(p, message, signature) {
			var rs struct{ R, S *big.Int }
			if rest, err := asn1.Unmarshal(signature, &rs); err == nil && len(rest) == 0 {
				raw := make([]byte, 64)
				rs.R.FillBytes(raw[:32])
				rs.S.FillBytes(raw[32:])
				return raw, nil
			}
		}
	case ed25519.PublicKey:
		if ed25519.Verify(p, message, signature) {
			return signature, nil
		}
	}
	return nil, errors.New("authxly: signature does not match signing key")
}
