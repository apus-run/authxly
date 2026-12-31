package interaction_test

import (
	"context"
	"net/url"
	"testing"
	"time"

	"github.com/apus-run/authxly/internal/interaction"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/model"
	"github.com/apus-run/authxly/storage/memory"
)

type unavailableConsent struct {
	model.ConsentStore
	writes int
}

func (*unavailableConsent) Find(context.Context, model.ConsentKey) (model.RememberedConsent, bool, error) {
	return model.RememberedConsent{}, false, context.DeadlineExceeded
}

func (s *unavailableConsent) Save(context.Context, model.ConsentKey, model.RememberedConsent) error {
	s.writes++
	return nil
}

func TestConsentReadFailure(t *testing.T) {
	db := ledger.Ledger{Store: memory.New()}
	client, err := db.SaveClient(t.Context(), model.Client{
		ID:           "web",
		Enabled:      true,
		GrantTypes:   []model.GrantType{model.GrantTypeAuthorizationCode},
		Scopes:       []string{"read"},
		Audiences:    []string{"api"},
		RedirectURIs: []string{"https://app.example/cb"},
	})
	if err != nil {
		t.Fatal(err)
	}

	store := &unavailableConsent{}
	who := model.Identity{Subject: "alice", SessionRef: "s", AuthTime: time.Now()}
	c := interaction.Flow{
		Service: interaction.Service{
			DB:       db,
			Audience: "api",
			Policy:   model.PolicyFunc(func(context.Context, model.Access) (bool, error) { return true, nil }),
			Status:   model.StatusFunc(func(context.Context, model.SessionRef, model.SubjectID) (bool, error) { return true, nil }),
		},
		Consents: store,
		Notify:   func(context.Context, model.GrantID, model.Access) {},
	}

	if _, _, err := c.Start(t.Context(), client, url.Values{"scope": {"read"}}, time.Now(), "proof", who); err != context.DeadlineExceeded {
		t.Fatalf("missing lookup failure: %v", err)
	}
	c.Issued(t.Context(), "code", interaction.Approval{Remember: true, Identity: who, Client: client, Access: model.Access{Scopes: client.Scopes}})
	if store.writes != 0 {
		t.Fatal("overwrote prior consent after a failed lookup")
	}
}
