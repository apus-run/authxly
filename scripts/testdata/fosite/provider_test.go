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

func provider(t *testing.T, deps ax.Dependencies) (http.Handler, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	h, err := fosite.New(fosite.Config{
		Issuer: issuer, Audience: "api", Secret: rand.Text() + rand.Text(), Key: x509.MarshalPKCS1PrivateKey(key),
		Clients: []fosite.Client{{ID: "web", Secret: rand.Text() + rand.Text(), Redirect: "https://rp.example/callback", Scopes: []string{"openid"}}},
	}, deps)
	if err != nil {
		t.Fatal(err)
	}
	return h, issuer + "/logout"
}
