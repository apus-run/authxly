package zitadel

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"errors"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/check"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

type publicKey struct {
	id  string
	pub *rsa.PublicKey
}

func (k publicKey) ID() string                         { return k.id }
func (k publicKey) Algorithm() jose.SignatureAlgorithm { return jose.RS256 }
func (k publicKey) Use() string                        { return "sig" }
func (k publicKey) Key() any                           { return k.pub }

type overlap struct {
	op.Storage
	extra []op.Key
}

// WithVerificationKeys adds public RS256 keys without changing the native signer.
// Pass its result into NewStorage. Build each generation from a fresh base.
func WithVerificationKeys(ctx context.Context, base op.Storage, extra ...op.Key) (op.Storage, error) {
	if check.Nil(base) {
		return nil, errors.New("missing signing storage")
	}
	s := overlap{Storage: base}
	for _, k := range extra {
		if check.Nil(k) || k.Use() != "sig" || k.Algorithm() != jose.RS256 {
			return nil, errors.New("expected RS256 signing public key")
		}
		pub, ok := k.Key().(*rsa.PublicKey)
		if !ok || pub == nil || pub.N == nil || pub.N.BitLen() < 2048 || pub.E < 3 || pub.E%2 == 0 {
			return nil, errors.New("invalid RSA public key")
		}
		der := x509.MarshalPKCS1PublicKey(pub)
		parsed, e := x509.ParsePKCS1PublicKey(der)
		if e != nil {
			return nil, e
		}
		s.extra = append(s.extra, publicKey{k.ID(), parsed})
	}
	if _, e := s.KeySet(ctx); e != nil {
		return nil, e
	}
	return s, nil
}
func (s overlap) KeySet(c context.Context) ([]op.Key, error) {
	keys, e := s.Storage.KeySet(c)
	if e != nil {
		return nil, e
	}
	all := append(keys[:len(keys):len(keys)], s.extra...)
	seen := map[string]bool{}
	for _, k := range all {
		if check.Nil(k) || k.ID() == "" || seen[k.ID()] {
			return nil, errors.New("missing or duplicate kid")
		}
		seen[k.ID()] = true
	}
	return all, nil
}

type dynamicKey struct {
	pub ax.PublicKey
}

func (k dynamicKey) ID() string { return k.pub.ID }
func (k dynamicKey) Algorithm() jose.SignatureAlgorithm {
	return jose.SignatureAlgorithm(k.pub.Algorithm)
}
func (k dynamicKey) Use() string { return "sig" }
func (k dynamicKey) Key() any    { return k.pub.Public }

type keySetStorage struct {
	op.Storage
	ks ax.KeySet
}

// WithKeySet wraps base so JWKS verification keys are resolved dynamically from
// ks on every request without restarting the OP.
func WithKeySet(base op.Storage, ks ax.KeySet) (op.Storage, error) {
	if check.Nil(base) || check.Nil(ks) {
		return nil, errors.New("missing signing storage or key set")
	}
	return keySetStorage{Storage: base, ks: ks}, nil
}

func (s keySetStorage) KeySet(c context.Context) ([]op.Key, error) {
	pubs, err := ax.ResolvePublicKeys(c, s.ks)
	if err != nil {
		return nil, err
	}
	out := make([]op.Key, 0, len(pubs))
	for _, p := range pubs {
		out = append(out, dynamicKey{pub: p})
	}
	return out, nil
}

// The native OP may serialize storage errors. Keep backend details private.
func (s *Storage) KeySet(ctx context.Context) ([]op.Key, error) {
	keys, err := s.Storage.KeySet(ctx)
	if err != nil {
		return nil, oidc.ErrServerError()
	}
	for _, key := range keys {
		if check.Nil(key) || check.Nil(key.Key()) {
			return nil, oidc.ErrServerError()
		}
	}
	return keys, nil
}

func (s *Storage) SigningKey(ctx context.Context) (op.SigningKey, error) {
	if state := endpoint(ctx); state != nil && state.signingKey != nil {
		return state.signingKey, nil
	}
	key, err := s.Storage.SigningKey(ctx)
	if err != nil || check.Nil(key) || check.Nil(key.Key()) {
		return nil, oidc.ErrServerError()
	}
	return key, nil
}
