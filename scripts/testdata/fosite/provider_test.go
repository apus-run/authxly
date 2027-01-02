package consumer

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"net/http"
	"testing"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/contrib/fosite"
)

func provider(t *testing.T, config ax.Config, browser ax.Browser) (http.Handler, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	config.Keys, err = ax.NewRSAKeySet(x509.MarshalPKCS1PrivateKey(key))
	if err != nil {
		t.Fatal(err)
	}
	a, err := ax.New(config)
	if err != nil {
		t.Fatal(err)
	}
	h, err := fosite.New(a, fosite.Config{Secret: rand.Text() + rand.Text(), Browser: browser})
	if err != nil {
		t.Fatal(err)
	}
	return h, issuer + "/logout"
}
