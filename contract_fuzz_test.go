package authxly_test

import (
	"crypto/ed25519"
	"net/http"
	"net/url"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
)

func FuzzUserCode(f *testing.F) {
	f.Add("bcdf-ghjk")
	f.Add("")
	f.Fuzz(func(t *testing.T, raw string) {
		code := ax.NormalizeUserCode(raw)
		if code != "" && (len(code) != 8 || ax.NormalizeUserCode(code) != code) {
			t.Fatal("normalization not idempotent")
		}
	})
}

func FuzzBind(f *testing.F) {
	f.Add("id=one")
	f.Add("id=a&id=b")
	f.Fuzz(func(t *testing.T, raw string) {
		r := &http.Request{Method: http.MethodGet, URL: &url.URL{RawQuery: raw}}
		if _, err := ax.Bind(r); err == nil {
			q, err := url.ParseQuery(raw)
			if err != nil || len(q) != 1 || len(q["id"]) != 1 || q.Get("id") == "" {
				t.Fatal("ambiguous binding")
			}
			if _, err := ax.Bind(r); err == nil {
				t.Fatal("request bound twice")
			}
		}
	})
}

func FuzzRedirectMatch(f *testing.F) {
	f.Add("https://rp.example/cb")
	f.Add("http://127.0.0.1/callback")
	f.Fuzz(func(t *testing.T, raw string) {
		if ax.MatchRedirectURI(raw, raw, false) != ax.ValidRedirectURI(raw, false) {
			t.Fatal("confidential redirect self-match")
		}
	})
}

// Fixed time makes parsing and validation deterministic across runs.
func FuzzProofInput(f *testing.F) {
	f.Add("e30.e30.")
	f.Add("")
	f.Fuzz(func(t *testing.T, raw string) {
		now := time.Unix(1800000000, 0)
		in := ax.DPoPVerifyInput{Proof: raw, Method: "POST", URI: "https://id.example/token", Now: now}
		proof, err := ax.VerifyDPoPProof(in)
		if err == nil && proof.JTI == "" {
			t.Fatal("accepted empty proof ID")
		}
	})
}

func FuzzRequestObject(f *testing.F) {
	public, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		f.Fatal(err)
	}
	keys := []ax.PublicKey{{ID: "test", Algorithm: ax.AlgEdDSA, Public: public}}
	f.Add("e30.e30.AA")
	f.Add("")
	f.Fuzz(func(t *testing.T, raw string) {
		req, err := ax.VerifyRequestObject(ax.JARVerifyInput{RequestObject: raw, Issuer: "https://id.example", ClientID: "web", Keys: keys, Now: time.Unix(1800000000, 0)})
		if err != nil && req != nil {
			t.Fatal("unverified request returned")
		}
	})
}
