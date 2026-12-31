package interaction_test

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/apus-run/authxly/internal/interaction"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/storage/memory"
)

type unavailableConsent struct {
	ledger.ConsentStore
	writes int
}

func (*unavailableConsent) Find(context.Context, ledger.ConsentKey) (ledger.RememberedConsent, bool, error) {
	return ledger.RememberedConsent{}, false, context.DeadlineExceeded
}

func (s *unavailableConsent) Save(context.Context, ledger.ConsentKey, ledger.RememberedConsent) error {
	s.writes++
	return nil
}

func TestConsentReadFailure(t *testing.T) {
	db := ledger.Ledger{Store: memory.New()}
	client, err := db.SaveClient(t.Context(), ledger.Client{
		ID: "web", Enabled: true, GrantTypes: []ledger.GrantType{ledger.GrantTypeAuthorizationCode},
		Scopes: []string{"read"}, Audiences: []string{"api"}, RedirectURIs: []string{"https://app.example/cb"},
	})
	if err != nil {
		t.Fatal(err)
	}

	store := &unavailableConsent{}
	who := ledger.Identity{Subject: "alice", SessionRef: "s", AuthTime: time.Now()}
	c := interaction.Flow{Service: interaction.Service{DB: db, Audience: "api", Policy: ledger.PolicyFunc(func(context.Context, ledger.Access) (bool, error) { return true, nil }), Status: ledger.StatusFunc(func(context.Context, string, string) (bool, error) { return true, nil })}, Consents: store, Notify: func(context.Context, string, ledger.Access) {}}

	if _, _, err := c.Start(t.Context(), client, url.Values{"scope": {"read"}}, time.Now(), "proof", who); err != context.DeadlineExceeded {
		t.Fatalf("missing lookup failure: %v", err)
	}
	c.Issued(t.Context(), "code", interaction.Approval{Remember: true, Identity: who, Client: client, Access: ledger.Access{Scopes: client.Scopes}})
	if store.writes != 0 {
		t.Fatal("overwrote prior consent after a failed lookup")
	}
}
