package authxly_test

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/model"
	"github.com/apus-run/authxly/storage/memory"
	"github.com/apus-run/authxly/store"
)

func TestAuthorityLocalDirectory(t *testing.T) {
	var s store.Store = memory.New()
	a, err := ax.New(ax.Config{
		Issuer:   "https://issuer.example",
		Audience: "api",
		Store:    s,
		Status:   ax.StatusFunc(func(context.Context, ax.SessionRef, ax.SubjectID) (bool, error) { return true, nil }),
		Policy:   ax.PolicyFunc(func(context.Context, ax.Access) (bool, error) { return true, nil }),
	})
	if err != nil {
		t.Fatal(err)
	}
	c, err := a.Admin().SaveClient(t.Context(), model.Client{
		ID:           "web",
		Enabled:      true,
		Scopes:       []string{"read"},
		GrantTypes:   []model.GrantType{model.GrantTypeAuthorizationCode},
		Audiences:    []string{"api"},
		RedirectURIs: []string{"https://rp.example/callback"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var id model.ClientID = c.ID
	got, err := a.Clients().Client(t.Context(), id)
	if err != nil || got.Revision != c.Revision {
		t.Fatalf("wrong directory %v", err)
	}
	if err := a.Admin().RevokeClientGrants(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	status, err := a.Outbox().Status(t.Context())
	if err != nil || status.Pending != 1 {
		t.Fatalf("unexpected outbox %v %v", status, err)
	}
	if err := a.Maintenance().ArchiveReceipt(t.Context(), "", time.Now()); !errors.Is(err, ax.ErrInvalid) {
		t.Fatal(err)
	}
}

func TestAuthorityConfigurationOwnership(t *testing.T) {
	cfg := ax.Config{
		Issuer:   "https://op.example",
		Audience: "api",
		Store:    memory.New(),
		Status:   ax.StatusFunc(func(context.Context, ax.SessionRef, ax.SubjectID) (bool, error) { return true, nil }),
		Policy:   ax.PolicyFunc(func(context.Context, ax.Access) (bool, error) { return true, nil }),
	}
	for _, change := range []func(*ax.Config){
		func(c *ax.Config) { c.Store = (*memory.Store)(nil) },
		func(c *ax.Config) { c.Clients = (*ax.StaticClients)(nil) },
		func(c *ax.Config) { c.Policy = ax.PolicyFunc(nil) },
		func(c *ax.Config) { c.Status = ax.StatusFunc(nil) },
		func(c *ax.Config) { c.Keys = (*ax.RotatingKeySet)(nil) },
		func(c *ax.Config) { c.ConsentTTL = time.Minute },
	} {
		bad := cfg
		change(&bad)
		if a, err := ax.New(bad); a != nil || !errors.Is(err, ax.ErrInvalid) {
			t.Fatalf("invalid config accepted: %v", err)
		}
	}
	clients, err := ax.NewStaticClients(ax.StaticClient{Client: ax.Client{
		ID:           "web",
		Enabled:      true,
		Revision:     "r1",
		GrantTypes:   []ax.GrantType{ax.GrantTypeAuthorizationCode},
		Scopes:       []string{"read"},
		RedirectURIs: []string{"https://rp.example/cb"},
		Audiences:    []string{"api"},
		Public:       true,
	}})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Clients = clients
	cfg.Tokens.Refresh = &ax.RefreshConfig{OnlineTTL: time.Hour}
	a, err := ax.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Tokens.Refresh.OnlineTTL = 2 * time.Hour
	detached := a.Config()
	detached.Tokens.Refresh.OnlineTTL = 3 * time.Hour
	if a.Config().Tokens.Refresh.OnlineTTL != time.Hour {
		t.Fatal("refresh settings alias caller storage")
	}
	if a.Admin().Clients() != clients || a.Clients() != clients {
		t.Fatal("directory drift")
	}
	if _, err = a.Admin().SaveClient(t.Context(), ax.Client{}); !errors.Is(err, ax.ErrExternalRegistry) {
		t.Fatalf("unexpected registry write: %v", err)
	}
	if err = a.Admin().RevokeClientGrants(t.Context(), "web"); !errors.Is(err, ax.ErrExternalRegistry) {
		t.Fatal(err)
	}
}

func TestConstructionErrorsAreNotAuthorizationDecisions(t *testing.T) {
	_, registryErr := ax.NewStaticClients()
	_, keyErr := ax.NewRotatingKeySet(ax.SigningKey{})
	for _, err := range []error{registryErr, keyErr} {
		if !errors.Is(err, ax.ErrInvalid) || ax.IsDenied(err) {
			t.Errorf("expected invalid input, got %v", err)
		}
	}
}

type decoratedStore struct {
	store.Store
	metadata []string
}

func TestAuthorityLocalValueStore(t *testing.T) {
	var wrapped store.Store = decoratedStore{Store: memory.New(), metadata: []string{"test"}}
	observer := ax.Observer(func(context.Context, ax.Observation) {})
	for _, s := range []store.Store{wrapped, observer.Store(wrapped)} {
		cfg := ax.Config{
			Issuer:   "https://op.example",
			Audience: "api",
			Store:    s,
			Status:   ax.StatusFunc(func(context.Context, ax.SessionRef, ax.SubjectID) (bool, error) { return true, nil }),
			Policy:   ax.PolicyFunc(func(context.Context, ax.Access) (bool, error) { return true, nil }),
		}
		a, err := ax.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		client := ax.Client{
			ID:         ax.ClientID(rand.Text()),
			Enabled:    true,
			GrantTypes: []ax.GrantType{ax.GrantTypeClientCredentials},
			Scopes:     []string{"read"},
			Audiences:  []string{"api"},
		}
		saved, err := a.Admin().SaveClient(t.Context(), client)
		if err != nil {
			t.Fatal(err)
		}
		got, err := a.Clients().Client(t.Context(), saved.ID)
		if err != nil || got.Revision != saved.Revision {
			t.Fatal("wrong directory", err)
		}
		if err := a.Admin().RevokeClientGrants(t.Context(), saved.ID); err != nil {
			t.Fatal(err)
		}
	}
}

func TestWorkerZeroValue(t *testing.T) {
	for _, w := range []*ax.Worker{nil, {}} {
		if _, err := w.RunOnce(t.Context()); !errors.Is(err, ax.ErrInvalid) {
			t.Fatal(err)
		}
		if err := w.Run(t.Context()); !errors.Is(err, ax.ErrInvalid) {
			t.Fatal(err)
		}
	}
}

func TestManagementInputClassification(t *testing.T) {
	ctx := t.Context()
	s := memory.New()
	admin, err := ax.NewAdmin("https://id.example", s)
	if err != nil {
		t.Fatal(err)
	}
	invalid := func(err error) {
		t.Helper()
		if !errors.Is(err, ax.ErrInvalid) || ax.IsDenied(err) {
			t.Errorf("expected invalid input without authorization denial, got %v", err)
		}
	}
	for _, n := range []int{0, 1001} {
		_, err := admin.Outbox().DeliverOrdered(ctx, n, func(context.Context, ax.Event) error { t.Fatal("called"); return nil })
		invalid(err)
		_, err = admin.DeliverLogoutJobs(ctx, n, func(context.Context, ax.LogoutJob) error { t.Fatal("called"); return nil })
		invalid(err)
	}
	_, err = admin.Outbox().DeliverOrdered(ctx, 1, nil)
	invalid(err)
	_, err = admin.DeliverLogoutJobs(ctx, 1, nil)
	invalid(err)
	invalid(ax.Ready(ctx, s, ""))
	invalid(ax.Ready(ctx, nil, "x"))
	invalid(ax.Checkpoint(ctx, nil, "", "x"))
	invalid(ax.Checkpoint(ctx, s, "a", "a"))
}
