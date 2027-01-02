package providercheck_test

import (
	"testing"

	s "github.com/zitadel/oidc/v3/example/server/storage"
	"github.com/zitadel/oidc/v3/pkg/op"

	z "github.com/apus-run/authxly/contrib/zitadel"
)

type nativeVerificationKey = op.Key
type legacyKey struct{ nativeVerificationKey }

func (legacyKey) ID() string { return "legacy 2024" }

func TestZitadelOverlap(t *testing.T) {
	c := t.Context()
	old, next := s.NewStorage(s.NewUserStore("https://issuer.example")), s.NewStorage(s.NewUserStore("https://issuer.example"))
	pubs, e := old.KeySet(c)
	check(t, e)
	// Native key IDs are opaque to Authxly; don't apply the root KeySet naming rules.
	if _, err := z.WithVerificationKeys(c, next, legacyKey{pubs[0]}); err != nil {
		t.Errorf("legacy verification key: %v", err)
	}
	both, e := z.WithVerificationKeys(c, next, pubs...)
	check(t, e)
	keys, e := both.KeySet(c)
	check(t, e)
	if len(keys) != 2 {
		t.Fatal("overlap")
	}
	for i, src := range []op.Storage{both, old} {
		key, e := src.SigningKey(c)
		check(t, e)
		if key.ID() != keys[i].ID() {
			t.Fatal("wrong active key")
		}
		signer, e := op.SignerFromKey(key)
		check(t, e)
		signed, e := signer.Sign([]byte("rotation fixture"))
		check(t, e)
		_, e = signed.Verify(keys[i].Key())
		check(t, e)
	}
	if _, e = z.WithVerificationKeys(c, both, pubs...); e == nil {
		t.Fatal("duplicate kid")
	}
	current, e := next.KeySet(c)
	check(t, e)
	if len(current) != 1 || current[0].ID() == pubs[0].ID() {
		t.Fatal("retirement")
	}
}
