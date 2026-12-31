package authxly

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"slices"
	"sync"
	"unicode"

	"github.com/apus-run/authxly/internal/check"
	"github.com/apus-run/authxly/model"
)

// Supported asymmetric JWS signing algorithms for dynamic KeySet.
// Symmetric algorithms (HS*) and "none" are intentionally unsupported.
const (
	AlgRS256 = model.AlgRS256
	AlgES256 = model.AlgES256
	AlgEdDSA = model.AlgEdDSA
)

// SigningKey pairs a key identifier and JWS algorithm with a standard crypto.Signer
// (local key, KMS, or HSM). Signer.Public() must match Algorithm.
type SigningKey struct {
	ID        string
	Algorithm string
	Signer    crypto.Signer // nil for keys constructed by NewRemoteKey
	remote    *remoteKey
}

// PublicKey returns the public verification view of k.
func (k SigningKey) PublicKey() PublicKey {
	var pub crypto.PublicKey
	if k.remote != nil {
		return k.remote.pub
	}
	if !check.Nil(k.Signer) {
		pub = k.Signer.Public()
	}
	return PublicKey{
		ID:        k.ID,
		Algorithm: k.Algorithm,
		Public:    pub,
	}
}

// Validate checks that k has a valid key ID, supported asymmetric algorithm,
// signing operation, and a public key matching Algorithm and minimum strength.
func (k SigningKey) Validate() error {
	if k.remote != nil {
		if k.Signer != nil || k.ID != k.remote.pub.ID || k.Algorithm != k.remote.pub.Algorithm {
			return ErrDenied
		}
	} else if check.Nil(k.Signer) {
		return ErrDenied
	}
	return k.PublicKey().Validate()
}

// PublicKey represents a verification key published in JWKS.
type PublicKey struct {
	ID        string
	Algorithm string
	Public    crypto.PublicKey
}

// Validate checks that k has a valid key ID, supported asymmetric algorithm,
// and a matching public key of sufficient cryptographic strength.
func (k PublicKey) Validate() error {
	if !validKeyID(k.ID) || k.Public == nil {
		return ErrDenied
	}
	switch k.Algorithm {
	case AlgRS256:
		pub, ok := k.Public.(*rsa.PublicKey)
		if !ok || pub == nil || pub.N == nil || pub.N.BitLen() < 2048 || pub.E < 3 || pub.E%2 == 0 {
			return ErrDenied
		}
		return nil
	case AlgES256:
		pub, ok := k.Public.(*ecdsa.PublicKey)
		if !ok || pub == nil || pub.Curve != elliptic.P256() || pub.X == nil || pub.Y == nil {
			return ErrDenied
		}
		return nil
	case AlgEdDSA:
		pub, ok := k.Public.(ed25519.PublicKey)
		if !ok || len(pub) != ed25519.PublicKeySize {
			return ErrDenied
		}
		return nil
	default:
		return ErrDenied
	}
}

func validKeyID(id string) bool {
	if id == "" || len(id) > 256 {
		return false
	}
	for _, r := range id {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func equalPublicKey(a, b crypto.PublicKey) bool {
	if a == nil || b == nil {
		return false
	}
	if eq, ok := a.(interface{ Equal(crypto.PublicKey) bool }); ok {
		return eq.Equal(b)
	}
	if ab, ok := a.(ed25519.PublicKey); ok {
		bb, ok := b.(ed25519.PublicKey)
		return ok && bytes.Equal(ab, bb)
	}
	return false
}

// KeySet supplies the active signing key and all currently published verification
// keys for zero-restart key rotation (pre-publish -> switch -> retire).
// Implementations must be concurrency safe and honor context cancellation.
type KeySet interface {
	SigningKey(ctx context.Context) (SigningKey, error)
	Keys(ctx context.Context) ([]PublicKey, error)
}

func validatePublicKeys(raw []PublicKey) ([]PublicKey, error) {
	if len(raw) == 0 {
		return nil, ErrDenied
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]PublicKey, 0, len(raw))
	for _, k := range raw {
		if err := k.Validate(); err != nil {
			return nil, err
		}
		if _, dup := seen[k.ID]; dup {
			return nil, ErrDuplicate
		}
		seen[k.ID] = struct{}{}
		out = append(out, k)
	}
	return out, nil
}

// ResolvePublicKeys fetches and validates all currently published verification
// keys from ks. It rejects empty sets, invalid keys, and duplicate key IDs.
func ResolvePublicKeys(ctx context.Context, ks KeySet) ([]PublicKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if check.Nil(ks) {
		return nil, ErrDenied
	}
	raw, err := ks.Keys(ctx)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return validatePublicKeys(raw)
}

type keySetSnapshot interface {
	snapshot(ctx context.Context) (SigningKey, []PublicKey, error)
}

// ResolveSigningKey fetches and validates the active signing key from ks and
// enforces the SPEC §7 invariant that the active key must be present in the
// currently published verification set with matching algorithm and public key.
func ResolveSigningKey(ctx context.Context, ks KeySet) (SigningKey, error) {
	if err := ctx.Err(); err != nil {
		return SigningKey{}, err
	}
	if check.Nil(ks) {
		return SigningKey{}, ErrDenied
	}
	var (
		sk   SigningKey
		pubs []PublicKey
		err  error
	)
	if snap, ok := ks.(keySetSnapshot); ok {
		sk, pubs, err = snap.snapshot(ctx)
		if err != nil {
			return SigningKey{}, err
		}
		if err := sk.Validate(); err != nil {
			return SigningKey{}, err
		}
		pubs, err = validatePublicKeys(pubs)
		if err != nil {
			return SigningKey{}, err
		}
	} else {
		sk, err = ks.SigningKey(ctx)
		if err != nil {
			return SigningKey{}, err
		}
		if err := sk.Validate(); err != nil {
			return SigningKey{}, err
		}
		pubs, err = ResolvePublicKeys(ctx, ks)
		if err != nil {
			return SigningKey{}, err
		}
	}
	activePub := sk.PublicKey().Public
	for _, p := range pubs {
		if p.ID == sk.ID {
			if p.Algorithm != sk.Algorithm || !equalPublicKey(activePub, p.Public) {
				return SigningKey{}, ErrDenied
			}
			return sk, nil
		}
	}
	return SigningKey{}, ErrDenied
}

// RotatingKeySet is a concurrency-safe in-memory KeySet supporting staged
// zero-restart key rotation: PrePublish -> Switch -> Retire.
// It accepts any crypto.Signer (local key, KMS, or HSM).
type RotatingKeySet struct {
	mu     sync.RWMutex
	active SigningKey
	extra  []PublicKey
}

var _ KeySet = (*RotatingKeySet)(nil)

// NewRotatingKeySet validates active and optional extra verification keys and
// rejects duplicate key IDs.
func NewRotatingKeySet(active SigningKey, extra ...PublicKey) (*RotatingKeySet, error) {
	if err := active.Validate(); err != nil {
		return nil, ErrInvalid
	}
	seen := map[string]struct{}{active.ID: {}}
	cloned := make([]PublicKey, 0, len(extra))
	for _, k := range extra {
		if err := k.Validate(); err != nil {
			return nil, ErrInvalid
		}
		if _, dup := seen[k.ID]; dup {
			return nil, ErrDuplicate
		}
		seen[k.ID] = struct{}{}
		cloned = append(cloned, k)
	}
	return &RotatingKeySet{active: active, extra: cloned}, nil
}

// SigningKey returns the currently active signing key.
func (r *RotatingKeySet) SigningKey(ctx context.Context) (SigningKey, error) {
	if err := ctx.Err(); err != nil {
		return SigningKey{}, err
	}
	if r == nil {
		return SigningKey{}, ErrDenied
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.active, nil
}

// Keys returns the active signing key's public key followed by all overlap
// verification keys.
func (r *RotatingKeySet) Keys(ctx context.Context) ([]PublicKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r == nil {
		return nil, ErrDenied
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]PublicKey, 0, 1+len(r.extra))
	out = append(out, r.active.PublicKey())
	out = append(out, r.extra...)
	return out, nil
}

func (r *RotatingKeySet) snapshot(ctx context.Context) (SigningKey, []PublicKey, error) {
	if err := ctx.Err(); err != nil {
		return SigningKey{}, nil, err
	}
	if r == nil {
		return SigningKey{}, nil, ErrDenied
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]PublicKey, 0, 1+len(r.extra))
	out = append(out, r.active.PublicKey())
	out = append(out, r.extra...)
	return r.active, out, nil
}

// PrePublish adds a future verification key to JWKS without changing the active
// signing key (stage 1 of rotation).
func (r *RotatingKeySet) PrePublish(pub PublicKey) error {
	if r == nil {
		return ErrDenied
	}
	if err := pub.Validate(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.active.ID == pub.ID {
		return ErrDuplicate
	}
	for _, existing := range r.extra {
		if existing.ID == pub.ID {
			return ErrDuplicate
		}
	}
	r.extra = append(r.extra, pub)
	return nil
}

// Switch promotes next to the active signing key (stage 2 of rotation).
// If next.ID was previously pre-published in the verification set, its matching
// entry is promoted cleanly (mismatched key material for the same ID is rejected).
// When keepPrevious is true, the previous active public key is retained in JWKS
// for the overlap window.
func (r *RotatingKeySet) Switch(next SigningKey, keepPrevious bool) error {
	if r == nil {
		return ErrDenied
	}
	if err := next.Validate(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.active.ID == next.ID {
		return ErrDuplicate
	}
	nextPub := next.PublicKey()
	nextExtra := make([]PublicKey, 0, len(r.extra)+1)
	for _, existing := range r.extra {
		if existing.ID == next.ID {
			if existing.Algorithm != nextPub.Algorithm || !equalPublicKey(existing.Public, nextPub.Public) {
				return ErrConflict
			}
			continue
		}
		nextExtra = append(nextExtra, existing)
	}
	if keepPrevious {
		nextExtra = append(nextExtra, r.active.PublicKey())
	}
	r.active = next
	r.extra = nextExtra
	return nil
}

// Retire removes a retired verification key from JWKS (stage 3 of rotation).
// Retiring the currently active signing key is always rejected with ErrDenied.
// Retiring an unknown key ID returns ErrNotFound.
func (r *RotatingKeySet) Retire(id string) error {
	if r == nil || !validKeyID(id) {
		return ErrDenied
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.active.ID == id {
		return ErrDenied
	}
	idx := slices.IndexFunc(r.extra, func(k PublicKey) bool { return k.ID == id })
	if idx < 0 {
		return ErrNotFound
	}
	r.extra = slices.Delete(r.extra, idx, idx+1)
	return nil
}

// SupportedAlgorithms returns the deduplicated list of JWS algorithms present
// across keys, preserving first-seen order.
func SupportedAlgorithms(keys []PublicKey) []string {
	if len(keys) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(keys))
	algs := make([]string, 0, len(keys))
	for _, k := range keys {
		if k.Algorithm == "" {
			continue
		}
		if _, ok := seen[k.Algorithm]; ok {
			continue
		}
		seen[k.Algorithm] = struct{}{}
		algs = append(algs, k.Algorithm)
	}
	return algs
}

// NewRSAKeySet loads a PKCS#1 private key and optional verification-only public
// keys. It preserves the key identifiers used by earlier Fosite configurations.
func NewRSAKeySet(privateDER []byte, previousDER ...[]byte) (*RotatingKeySet, error) {
	key, err := x509.ParsePKCS1PrivateKey(privateDER)
	if err != nil {
		return nil, fmt.Errorf("authxly: invalid PKCS#1 signing key: %w", ErrInvalid)
	}
	id := func(public *rsa.PublicKey) string {
		sum := sha256.Sum256(x509.MarshalPKCS1PublicKey(public))
		return hex.EncodeToString(sum[:])
	}
	extra := make([]PublicKey, 0, len(previousDER))
	for _, raw := range previousDER {
		k, err := x509.ParsePKCS1PublicKey(raw)
		if err != nil {
			return nil, fmt.Errorf("authxly: invalid PKCS#1 verification key: %w", ErrInvalid)
		}
		extra = append(extra, PublicKey{ID: id(k), Algorithm: AlgRS256, Public: k})
	}
	return NewRotatingKeySet(SigningKey{ID: id(&key.PublicKey), Algorithm: AlgRS256, Signer: key}, extra...)
}
