package fosite

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"net/http/httptest"
	"testing"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/apus-run/authxly/internal/protocol"
)

func verifyOverlap(t *testing.T, c flowConfig, h protocol.Host, raw string) {
	t.Helper()
	old, e := x509.ParsePKCS1PrivateKey(c.Key)
	must(e)
	pub := x509.MarshalPKCS1PublicKey(&old.PublicKey)
	signed, e := jose.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
	must(e)
	kid := signed.Signatures[0].Header.KeyID
	if kid != digest(string(pub)) {
		t.Fatalf("unexpected signing kid %q", kid)
	}
	next, e := rsa.GenerateKey(rand.Reader, 2048)
	must(e)
	c.Key = x509.MarshalPKCS1PrivateKey(next)
	keys := func(extra ...[]byte) jose.JSONWebKeySet {
		c.VerificationKeys = extra
		p, e := newFlow(c, h)
		must(e)
		w := httptest.NewRecorder()
		p.ServeHTTP(w, httptest.NewRequest("GET", "/jwks", nil))
		var set jose.JSONWebKeySet
		must(json.Unmarshal(w.Body.Bytes(), &set))
		return set
	}
	set := keys(pub)
	if len(set.Keys) != 2 || len(set.Key(kid)) != 1 || set.Keys[0].KeyID == kid {
		t.Fatal("overlap")
	}
	_, e = signed.Verify(set.Key(kid)[0].Key)
	must(e)
	retired := keys()
	if len(retired.Key(kid)) != 0 {
		t.Fatal("retired key still published")
	}
	c.VerificationKeys = [][]byte{pub, pub}
	if _, e = newFlow(c, h); e == nil {
		t.Fatal("duplicate key")
	}
}
