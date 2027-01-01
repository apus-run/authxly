package authxly

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/apus-run/authxly/internal/check"
	"github.com/apus-run/authxly/internal/ledger"
)

// Config binds one issuer and a default audience to a dedicated store namespace.
// Leave Clients nil to use the local directory. Host services must support
// concurrent use. New snapshots options but does not own the services.
type Config struct {
	Issuer     string
	Audience   string
	Store      Store
	Clients    ClientRegistry
	Status     SessionStatus
	Policy     Policy
	Consents   ConsentStore
	ConsentTTL time.Duration
	Tokens     Tokens
	Claims     ClaimsSource
	Keys       KeySet
	// Resources adds absolute, fragment-free resource URIs for Fosite.
	Resources []string
}

// Authority owns one validated configuration. It starts no goroutines.
// Keep this capability within trusted host code.
type Authority struct {
	config       Config
	admin        *Admin
	interactions Interactions
}

func (c Config) snapshot() Config {
	c.Resources = slices.Clone(c.Resources)
	if c.Tokens.Refresh != nil {
		r := *c.Tokens.Refresh
		c.Tokens.Refresh = &r
	}
	return c
}

// New prepares shared policy, client and storage bindings for an interactive issuer.
func New(c Config) (*Authority, error) {
	admin, err := NewAdmin(c.Issuer, c.Store)
	if err != nil {
		return nil, err
	}
	c.Store = admin.ledger.Store
	if c.Clients == nil {
		c.Clients = admin.Clients()
	}
	switch {
	case c.Audience == "":
		return nil, fmt.Errorf("authxly: missing Audience: %w", ErrInvalid)
	case check.Nil(c.Status):
		return nil, fmt.Errorf("authxly: missing Status: %w", ErrInvalid)
	case check.Nil(c.Policy):
		return nil, fmt.Errorf("authxly: missing Policy: %w", ErrInvalid)
	case check.Nil(c.Clients):
		return nil, fmt.Errorf("authxly: nil Clients: %w", ErrInvalid)
	case c.ConsentTTL < 0 || c.ConsentTTL > 0 && c.Consents == nil || c.Consents != nil && check.Nil(c.Consents):
		return nil, fmt.Errorf("authxly: invalid Consents or ConsentTTL: %w", ErrInvalid)
	case c.Claims != nil && check.Nil(c.Claims):
		return nil, fmt.Errorf("authxly: nil Claims: %w", ErrInvalid)
	case c.Keys != nil && check.Nil(c.Keys):
		return nil, fmt.Errorf("authxly: nil Keys: %w", ErrInvalid)
	}
	for _, target := range c.Resources {
		if !check.Resource(target) {
			return nil, fmt.Errorf("authxly: invalid resource URI: %w", ErrInvalid)
		}
	}
	admin.consents = c.Consents
	admin.ledger.Registry = c.Clients
	admin.external = admin.ledger.External()
	c = c.snapshot()
	return &Authority{config: c, admin: admin, interactions: newInteractions(c)}, nil
}

// Config returns a detached copy of the options with the selected directory.
func (a *Authority) Config() Config                           { return a.config.snapshot() }
func (a *Authority) Admin() *Admin                            { return a.admin }
func (a *Authority) Clients() ClientRegistry                  { return a.config.Clients }
func (a *Authority) Interactions() Interactions               { return a.interactions }
func (a *Authority) Outbox() *Outbox                          { return a.admin.Outbox() }
func (a *Authority) Maintenance() *Maintenance                { return a.admin.Maintenance() }
func (a *Authority) Worker(cfg WorkerConfig) (*Worker, error) { return a.admin.Worker(cfg) }

// Worker runs the configured queues and retention tasks.
type Worker struct{ runner *ledger.Worker }

func (w *Worker) Run(ctx context.Context) error {
	if w == nil {
		return ErrInvalid
	}
	return w.runner.Run(ctx)
}
func (w *Worker) RunOnce(ctx context.Context) (WorkReport, error) {
	if w == nil {
		return WorkReport{}, ErrInvalid
	}
	return w.runner.RunOnce(ctx)
}
