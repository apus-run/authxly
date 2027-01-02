package authxly_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"slices"
	"sync"
	"testing"

	ax "github.com/apus-run/authxly"
)

// kmsSigner wraps a crypto.Signer without exposing the underlying private key type,
// modeling a remote KMS/HSM signer.
type kmsSigner struct {
	inner crypto.Signer
}

func (k kmsSigner) Public() crypto.PublicKey { return k.inner.Public() }
func (k kmsSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return k.inner.Sign(r, digest, opts)
}

func mustRSA(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("rsa.GenerateKey(%d): %v", bits, err)
	}
	return k
}

func TestKeyValidation(t *testing.T) {
	rsa2048 := mustRSA(t, 2048)
	rsa1024 := mustRSA(t, 1024)
	ec256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ec384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	validCases := []ax.SigningKey{
		{ID: "rsa-1", Algorithm: ax.AlgRS256, Signer: kmsSigner{rsa2048}},
		{ID: "ec-1", Algorithm: ax.AlgES256, Signer: kmsSigner{ec256}},
		{ID: "ed-1", Algorithm: ax.AlgEdDSA, Signer: kmsSigner{edPriv}},
	}
	for _, sk := range validCases {
		if err := sk.Validate(); err != nil {
			t.Errorf("valid key %q rejected: %v", sk.ID, err)
		}
	}

	invalidCases := []struct {
		name string
		sk   ax.SigningKey
	}{
		{"empty kid", ax.SigningKey{ID: "", Algorithm: ax.AlgRS256, Signer: rsa2048}},
		{"whitespace kid", ax.SigningKey{ID: "bad kid", Algorithm: ax.AlgRS256, Signer: rsa2048}},
		{"control kid", ax.SigningKey{ID: "bad\nkid", Algorithm: ax.AlgRS256, Signer: rsa2048}},
		{"nil signer", ax.SigningKey{ID: "k1", Algorithm: ax.AlgRS256, Signer: nil}},
		{"none alg", ax.SigningKey{ID: "k1", Algorithm: "none", Signer: rsa2048}},
		{"HS256 alg", ax.SigningKey{ID: "k1", Algorithm: "HS256", Signer: rsa2048}},
		{"weak RSA 1024", ax.SigningKey{ID: "k1", Algorithm: ax.AlgRS256, Signer: rsa1024}},
		{"P-384 with ES256", ax.SigningKey{ID: "k1", Algorithm: ax.AlgES256, Signer: ec384}},
		{"alg/key mismatch RSA+ES256", ax.SigningKey{ID: "k1", Algorithm: ax.AlgES256, Signer: rsa2048}},
		{"alg/key mismatch EC+RS256", ax.SigningKey{ID: "k1", Algorithm: ax.AlgRS256, Signer: ec256}},
		{"alg/key mismatch Ed+ES256", ax.SigningKey{ID: "k1", Algorithm: ax.AlgES256, Signer: edPriv}},
	}
	for _, tc := range invalidCases {
		if err := tc.sk.Validate(); !errors.Is(err, ax.ErrDenied) {
			t.Errorf("%s: got %v, want ErrDenied", tc.name, err)
		}
	}
}

func TestRotatingKeySetZeroRestartLifecycle(t *testing.T) {
	ctx := t.Context()
	keyA := ax.SigningKey{ID: "kid-a", Algorithm: ax.AlgRS256, Signer: kmsSigner{mustRSA(t, 2048)}}
	ecB, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyB := ax.SigningKey{ID: "kid-b", Algorithm: ax.AlgES256, Signer: kmsSigner{ecB}}
	ecOther, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Duplicate extra key at construction rejected.
	if _, err := ax.NewRotatingKeySet(keyA, keyA.PublicKey()); !errors.Is(err, ax.ErrDuplicate) {
		t.Fatalf("duplicate initial key: got %v, want ErrDuplicate", err)
	}

	ks, err := ax.NewRotatingKeySet(keyA)
	if err != nil {
		t.Fatalf("NewRotatingKeySet: %v", err)
	}

	// Initial state: only A.
	active, err := ax.ResolveSigningKey(ctx, ks)
	if err != nil || active.ID != "kid-a" {
		t.Fatalf("initial active = (%q, %v)", active.ID, err)
	}

	// Stage 1: PrePublish B.
	if err := ks.PrePublish(keyB.PublicKey()); err != nil {
		t.Fatalf("PrePublish B: %v", err)
	}
	if err := ks.PrePublish(keyB.PublicKey()); !errors.Is(err, ax.ErrDuplicate) {
		t.Fatalf("duplicate PrePublish: got %v, want ErrDuplicate", err)
	}
	pubs, err := ax.ResolvePublicKeys(ctx, ks)
	if err != nil || len(pubs) != 2 || pubs[0].ID != "kid-a" || pubs[1].ID != "kid-b" {
		t.Fatalf("after PrePublish: pubs=%+v err=%v", pubs, err)
	}
	if algs := ax.SupportedAlgorithms(pubs); !slices.Equal(algs, []string{ax.AlgRS256, ax.AlgES256}) {
		t.Fatalf("SupportedAlgorithms = %v", algs)
	}

	// Switching with mismatched key material for pre-published kid-b must fail.
	mismatchedB := ax.SigningKey{ID: "kid-b", Algorithm: ax.AlgES256, Signer: ecOther}
	if err := ks.Switch(mismatchedB, true); !errors.Is(err, ax.ErrConflict) {
		t.Fatalf("Switch mismatched pre-published key: got %v, want ErrConflict", err)
	}

	// Stage 2: Switch active to B, keeping A for overlap.
	if err := ks.Switch(keyB, true); err != nil {
		t.Fatalf("Switch to B: %v", err)
	}
	active, err = ax.ResolveSigningKey(ctx, ks)
	if err != nil || active.ID != "kid-b" || active.Algorithm != ax.AlgES256 {
		t.Fatalf("after Switch: active=%+v err=%v", active, err)
	}
	pubs, err = ax.ResolvePublicKeys(ctx, ks)
	if err != nil || len(pubs) != 2 || pubs[0].ID != "kid-b" || pubs[1].ID != "kid-a" {
		t.Fatalf("after Switch: pubs=%+v err=%v", pubs, err)
	}

	// Retiring active key B must be denied.
	if err := ks.Retire("kid-b"); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("Retire active key: got %v, want ErrDenied", err)
	}

	// Stage 3: Retire A after overlap window.
	if err := ks.Retire("kid-a"); err != nil {
		t.Fatalf("Retire A: %v", err)
	}
	if err := ks.Retire("kid-a"); !errors.Is(err, ax.ErrNotFound) {
		t.Fatalf("Retire missing key: got %v, want ErrNotFound", err)
	}
	pubs, err = ax.ResolvePublicKeys(ctx, ks)
	if err != nil || len(pubs) != 1 || pubs[0].ID != "kid-b" {
		t.Fatalf("after Retire: pubs=%+v err=%v", pubs, err)
	}

	// Concurrent reads and rotation are race-free.
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyC := ax.SigningKey{ID: "kid-c", Algorithm: ax.AlgEdDSA, Signer: edPriv}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				if _, err := ax.ResolveSigningKey(ctx, ks); err != nil {
					t.Errorf("concurrent ResolveSigningKey: %v", err)
				}
			}
		}()
	}
	_ = ks.PrePublish(keyC.PublicKey())
	_ = ks.Switch(keyC, true)
	_ = ks.Retire("kid-b")
	wg.Wait()
}

type brokenKeySet struct {
	signing ax.SigningKey
	pubs    []ax.PublicKey
	signErr error
	pubErr  error
}

func (b brokenKeySet) SigningKey(context.Context) (ax.SigningKey, error) {
	return b.signing, b.signErr
}
func (b brokenKeySet) Keys(context.Context) ([]ax.PublicKey, error) {
	return b.pubs, b.pubErr
}

func TestResolveKeySetSpec7Invariants(t *testing.T) {
	ctx := t.Context()
	ec1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ec2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sk1 := ax.SigningKey{ID: "k1", Algorithm: ax.AlgES256, Signer: ec1}
	sk2 := ax.SigningKey{ID: "k2", Algorithm: ax.AlgES256, Signer: ec2}

	// Active key absent from published JWKS -> denied (SPEC §7).
	if _, err := ax.ResolveSigningKey(ctx, brokenKeySet{
		signing: sk1,
		pubs:    []ax.PublicKey{sk2.PublicKey()},
	}); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("active absent from JWKS: got %v, want ErrDenied", err)
	}

	// Active kid matches, but published public key material differs -> denied.
	if _, err := ax.ResolveSigningKey(ctx, brokenKeySet{
		signing: sk1,
		pubs:    []ax.PublicKey{{ID: "k1", Algorithm: ax.AlgES256, Public: ec2.Public()}},
	}); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("mismatched public key material: got %v, want ErrDenied", err)
	}

	// Duplicate kid in JWKS -> ErrDuplicate.
	if _, err := ax.ResolvePublicKeys(ctx, brokenKeySet{
		pubs: []ax.PublicKey{sk1.PublicKey(), sk1.PublicKey()},
	}); !errors.Is(err, ax.ErrDuplicate) {
		t.Fatalf("duplicate kid in JWKS: got %v, want ErrDuplicate", err)
	}

	// Empty JWKS -> ErrDenied.
	if _, err := ax.ResolvePublicKeys(ctx, brokenKeySet{}); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("empty JWKS: got %v, want ErrDenied", err)
	}

	// Operational KMS error propagates fail-closed.
	kmsDown := errors.New("kms unreachable")
	if _, err := ax.ResolveSigningKey(ctx, brokenKeySet{signErr: kmsDown}); !errors.Is(err, kmsDown) {
		t.Fatalf("kms error: got %v, want kmsDown", err)
	}

	// Cancelled context fails fast.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := ax.ResolveSigningKey(cctx, brokenKeySet{signing: sk1, pubs: []ax.PublicKey{sk1.PublicKey()}}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context: got %v, want context.Canceled", err)
	}
}
