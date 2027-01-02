package ssohttp

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/apus-run/authxly/internal/interaction"
)

func TestIssuerBoundary(t *testing.T) {
	issuer := "https://one.example"
	f := Flow{Issuer: func(context.Context) string { return issuer }, Audience: "api"}
	proof := func(sub string) string { return interaction.ConsentProof(f.proof(t.Context(), "browser"), sub) }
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
