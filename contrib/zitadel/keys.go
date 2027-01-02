package zitadel

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"net/http"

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
		// Native key IDs are opaque. PKCS#1 parsing below also checks
		// the modulus sign and the 31-bit exponent limit.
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
	var keys []op.Key
	var err error
	if s.deps.KeySet != nil {
		keys, err = keySetStorage{ks: s.deps.KeySet}.KeySet(ctx)
	} else {
		keys, err = s.Storage.KeySet(ctx)
	}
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
	if s.deps.KeySet != nil {
		key, err := ax.ResolveSigningKey(ctx, s.deps.KeySet)
		if err != nil {
			return nil, oidc.ErrServerError()
		}
		return opSigner{ctx, key}, nil
	}
	key, err := s.Storage.SigningKey(ctx)
	if err != nil || check.Nil(key) || check.Nil(key.Key()) {
		return nil, oidc.ErrServerError()
	}
	return key, nil
}

// Bind the native JOSE adapter to this request and this key generation.
type opSigner struct {
	ctx context.Context
	key ax.SigningKey
}

func (s opSigner) Public() *jose.JSONWebKey {
	return &jose.JSONWebKey{Key: s.key.PublicKey().Public, KeyID: s.key.ID, Algorithm: s.key.Algorithm, Use: "sig"}
}
func (s opSigner) Algs() []jose.SignatureAlgorithm {
	return []jose.SignatureAlgorithm{jose.SignatureAlgorithm(s.key.Algorithm)}
}
func (s opSigner) SignPayload(input []byte, alg jose.SignatureAlgorithm) ([]byte, error) {
	if string(alg) != s.key.Algorithm {
		return nil, ax.ErrInvalid
	}
	sig, err := s.key.Sign(s.ctx, input)
	if err != nil {
		if state := endpoint(s.ctx); state != nil {
			state.failure = http.StatusServiceUnavailable
		}
		return nil, oidc.ErrServerError()
	}
	return sig, nil
}

func (s opSigner) SignatureAlgorithm() jose.SignatureAlgorithm {
	return jose.SignatureAlgorithm(s.key.Algorithm)
}
func (s opSigner) Key() any   { return s }
func (s opSigner) ID() string { return s.key.ID }

func (s *Storage) SignatureAlgorithms(ctx context.Context) ([]jose.SignatureAlgorithm, error) {
	if s.deps.KeySet == nil {
		return s.Storage.SignatureAlgorithms(ctx)
	}
	keys, err := ax.ResolvePublicKeys(ctx, s.deps.KeySet)
	if err != nil {
		return nil, oidc.ErrServerError()
	}
	var out []jose.SignatureAlgorithm
	for _, alg := range ax.SupportedAlgorithms(keys) {
		out = append(out, jose.SignatureAlgorithm(alg))
	}
	return out, nil
}
