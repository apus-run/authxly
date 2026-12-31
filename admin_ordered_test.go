package authxly_test

import (
	"context"
	"testing"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/protocol"
	"github.com/apus-run/authxly/storage/memory"
)

func TestLocalDirectoryAndOrderedDelivery(t *testing.T) {
	ctx := t.Context()
	deps := protocol.Host{Store: memory.New()}
	admin, err := ax.NewAdmin("https://id.example", deps.Store)
	if err != nil {
		t.Fatal(err)
	}
	c, err := admin.SaveClient(ctx, ax.Client{ID: "web", Enabled: true, GrantTypes: []ax.GrantType{ax.GrantTypeAuthorizationCode}, RedirectURIs: []string{"https://rp.example/cb"}, Scopes: []string{"read"}, Audiences: []string{"api"}})
	if err != nil {
		t.Fatal(err)
	}
	if got, ok, err := deps.ResolveClient(ctx, string(c.ID)); err != nil || !ok || got.Revision != c.Revision {
		t.Fatalf("local registration not resolved: %v %v", ok, err)
	}
	if err := admin.RevokeClientGrants(ctx, "web"); err != nil {
		t.Fatal(err)
	}
	n, err := admin.Outbox().DeliverOrdered(ctx, 1, func(_ context.Context, e ax.Event) error {
		if e.Kind != ax.EventClientGrantsRevoked {
			t.Fatal(e.Kind)
		}
		return nil
	})
	if err != nil || n != 1 {
		t.Fatalf("deliver %d %v", n, err)
	}
}
