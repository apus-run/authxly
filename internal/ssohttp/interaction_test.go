package ssohttp

import (
	"context"
	"net/http/httptest"
	"testing"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/memory"
)

type unavailableConsent struct {
	ax.ConsentStore
	writes int
}

func (*unavailableConsent) Find(context.Context, ax.ConsentKey) (ax.RememberedConsent, bool, error) {
	return ax.RememberedConsent{}, false, context.DeadlineExceeded
}

func (s *unavailableConsent) Save(context.Context, ax.ConsentKey, ax.RememberedConsent) error {
	s.writes++
	return nil
}

func TestConsentReadFailure(t *testing.T) {
	db := ax.Ledger{Store: memory.New()}
	client, err := db.SaveClient(t.Context(), ax.Client{
		ID: "web", Enabled: true, GrantTypes: []ax.GrantType{ax.GrantTypeAuthorizationCode},
		Scopes: []string{"read"}, Audiences: []string{"api"}, RedirectURIs: []string{"https://app.example/cb"},
	})
	if err != nil {
		t.Fatal(err)
	}

	store := &unavailableConsent{}
	c := Flow{Issuer: func(context.Context) string { return "" }, Audience: "api", Host: ax.Dependencies{
		Store:   db.Store,
		Browser: ax.Browser{Consents: store},
	}}
	if _, _, err := c.rememberedConsent(t.Context(), "alice", client); err != context.DeadlineExceeded {
		t.Fatalf("missing lookup failure: %v", err)
	}
	c.saveRememberedConsent(t.Context(), "alice", client, client.Scopes)
	if store.writes != 0 {
		t.Fatal("overwrote prior consent after a failed lookup")
	}
}

func TestIssuerBoundary(t *testing.T) {
	issuer := "https://one.example"
	f := Flow{Issuer: func(context.Context) string { return issuer }, Audience: "api"}
	proof := func(sub string) string { return consentProof(f.proof(t.Context(), "browser"), sub) }
	a := proof("alice")
	if proof("bob") == a {
		t.Fatal("subject mismatch accepted")
	}
	issuer = "https://two.example"
	if proof("alice") == a {
		t.Fatal("issuer mismatch accepted")
	}
}

func TestIssuerOrigin(t *testing.T) {
	r := httptest.NewRequest("POST", "https://op.example/t/consent", nil)
	r.Header.Set("Origin", "https://op.example")
	if !sameOrigin(r, "https://OP.example:443/t") || sameOrigin(r, "https://op.example:8443/t") {
		t.Fatal("browser origin mismatch")
	}
	r.Header.Set("Origin", "https://op.example/t")
	if sameOrigin(r, "https://op.example/t") {
		t.Fatal("accepted issuer as origin")
	}
}
