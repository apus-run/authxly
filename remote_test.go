package authxly_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	ax "github.com/apus-run/authxly"
	"testing"
)

func TestRemoteKey(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	for alg, local := range map[string]crypto.Signer{ax.AlgRS256: mustRSA(t, 2048), ax.AlgES256: ec, ax.AlgEdDSA: ed} {
		t.Run(alg, func(t *testing.T) {
			pub := ax.PublicKey{ID: "remote", Algorithm: alg, Public: local.Public()}
			calls := 0
			key, err := ax.NewRemoteKey(pub, func(ctx context.Context, in []byte, opts crypto.SignerOpts) ([]byte, error) {
				if ctx != t.Context() {
					t.Fatal("request context lost")
				}
				calls++
				if calls == 2 {
					return []byte("wrong"), nil
				}
				return local.Sign(rand.Reader, in, opts)
			})
			if err != nil {
				t.Fatal(err)
			}
			ks, err := ax.NewRotatingKeySet(key)
			if err != nil {
				t.Fatal(err)
			}
			key, err = ax.ResolveSigningKey(t.Context(), ks)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := key.Sign(t.Context(), []byte("header.payload"))
			if err != nil || len(raw) == 0 || alg == ax.AlgES256 && len(raw) != 64 {
				t.Fatal(err, len(raw))
			}
			if _, err = key.Sign(t.Context(), []byte("header.payload")); err == nil {
				t.Fatal("bad response")
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if _, err = key.Sign(ctx, []byte("header.payload")); !errors.Is(err, context.Canceled) || calls != 2 {
				t.Fatal(err, calls)
			}
		})
	}
}
