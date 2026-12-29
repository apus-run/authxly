package consumer

import (
	"crypto/rand"
	"net/http"
	"testing"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/contrib/zitadel"
	"github.com/zitadel/oidc/v3/pkg/op"
)

func provider(t *testing.T, deps ax.Dependencies) (http.Handler, string) {
	t.Helper()
	// Logout without a token hint or redirect needs no native client or keys.
	store, err := zitadel.NewStorage(struct{ op.Storage }{}, deps, "api")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &op.Config{CodeMethodS256: true, CryptoKeyId: "test"}
	rand.Read(cfg.CryptoKey[:])
	p, err := op.NewProvider(cfg, store, op.StaticIssuer(issuer))
	if err != nil {
		t.Fatal(err)
	}
	h, err := zitadel.New(p, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	return store.Browser(h), issuer + p.EndSessionEndpoint().Relative()
}
