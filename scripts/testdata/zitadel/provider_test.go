package consumer

import (
	"crypto/rand"
	"net/http"
	"testing"

	"github.com/zitadel/oidc/v3/pkg/op"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/contrib/zitadel"
)

func provider(t *testing.T, config ax.Config, browser ax.Browser) (http.Handler, string) {
	t.Helper()
	// Logout without a token hint or redirect needs no native client or keys.
	a, err := ax.New(config)
	if err != nil {
		t.Fatal(err)
	}
	store, err := zitadel.NewStorage(struct{ op.Storage }{}, a, browser)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &op.Config{CodeMethodS256: true, CryptoKeyId: "test"}
	rand.Read(cfg.CryptoKey[:])
	p, err := op.NewProvider(cfg, store, op.StaticIssuer(issuer))
	if err != nil {
		t.Fatal(err)
	}
	h, err := zitadel.New(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	return h, issuer + p.EndSessionEndpoint().Relative()
}
