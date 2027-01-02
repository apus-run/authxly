package authxly

import (
	"context"
	"errors"
	"fmt"

	"github.com/apus-run/authxly/internal/check"
	"github.com/apus-run/authxly/internal/ledger"
)

// Admin manages one issuer's local state without exposing protocol issuance.
// Use a separate store namespace per tenant, issuer and engine.
type Admin struct {
	ledger   ledger.Ledger
	external bool
	consents ConsentStore
}

// NewAdmin binds management and background work to the same issuer and store.
// For an external client directory, manage registrations in that directory.
func NewAdmin(issuer string, store Store) (*Admin, error) {
	_, err := ParseIssuer(issuer)
	if err != nil || check.Nil(store) {
		return nil, fmt.Errorf("authxly: canonical HTTPS issuer and Store required: %w", ErrInvalid)
	}
	return &Admin{ledger: ledger.Ledger{Issuer: issuer, Store: ledger.StableStore(store)}}, nil
}

// Clients returns the selected registry for use by the protocol handler.
func (a *Admin) Clients() ClientRegistry {
	if a.ledger.Registry != nil {
		return a.ledger.Registry
	}
	return ledger.LocalClients(a.ledger.Store)
}

// Client also returns disabled registrations, so an administrator can edit them.
func (a *Admin) Client(ctx context.Context, id ClientID) (Client, error) {
	if id == "" {
		return Client{}, ErrInvalid
	}
	if a.external {
		return Client{}, ErrExternalRegistry
	}
	c, found, err := a.ledger.LookupClient(ctx, string(id))
	if err == nil && !found {
		return Client{}, ErrNotFound
	}
	return c, err
}

// SaveClient creates a registration or replaces its exact revision.
func (a *Admin) SaveClient(ctx context.Context, c Client) (Client, error) {
	if a.external {
		return Client{}, ErrExternalRegistry
	}
	return a.ledger.SaveClient(ctx, c)
}

func (a *Admin) SaveClientSecrets(ctx context.Context, id ClientID, secrets []ClientSecret) error {
	if a.external {
		return ErrExternalRegistry
	}
	return a.ledger.SaveClientSecrets(ctx, string(id), secrets)
}

// RevokeClientGrants permanently invalidates a local client's credentials
// and pending authorizations without scanning the grant index.
func (a *Admin) RevokeClientGrants(ctx context.Context, id ClientID) error {
	if a.external {
		return ErrExternalRegistry
	}
	return a.ledger.RevokeClientGrants(ctx, id)
}

// RevokeGrant also revokes the associated refresh family.
func (a *Admin) RevokeGrant(ctx context.Context, id GrantID) error {
	return a.ledger.RevokeGrant(ctx, string(id))
}

func (a *Admin) RevokeFamily(ctx context.Context, id FamilyID) error {
	return a.ledger.RevokeFamily(ctx, string(id))
}

// RevokeSession atomically blocks the session and queues host termination.
func (a *Admin) RevokeSession(ctx context.Context, ref SessionRef) error {
	return a.ledger.RevokeSession(ctx, string(ref))
}

func (a *Admin) LogoutPending(ctx context.Context, ref SessionRef) (bool, error) {
	if ref == "" {
		return false, ErrInvalid
	}
	return a.ledger.LogoutPending(ctx, string(ref))
}

func (a *Admin) RetryLogout(ctx context.Context, ref SessionRef, end EndSession) error {
	if ref == "" {
		return ErrInvalid
	}
	if end == nil {
		return ErrInvalid
	}
	return a.ledger.RetryLogout(ctx, string(ref), end)
}

func (a *Admin) RevokeSubject(ctx context.Context, id SubjectID) error {
	return a.ledger.RevokeSubject(ctx, string(id))
}

func (a *Admin) SetSubjectEnabled(ctx context.Context, id SubjectID, enabled bool) error {
	return a.ledger.SetSubjectEnabled(ctx, string(id), enabled)
}

// Grants returns one issuer-scoped page. A grant record is an audit fact,
// not an authorization decision. Include revoked records until cleanup.
func (a *Admin) Grants(ctx context.Context, q GrantQuery) (GrantPage, error) {
	var page GrantPage
	err := a.ledger.Store.View(ctx, func(r Reader) error {
		var err error
		q.Issuer = a.ledger.Issuer
		page, err = r.Grants(ctx, q)
		return err
	})
	if err != nil {
		return GrantPage{}, err
	}
	return page, nil
}

// RevokeGrants revokes one page and appends its events in the same commit.
// Continue with Next until empty. Use RevokeSubject for an immediate barrier.
func (a *Admin) RevokeGrants(ctx context.Context, q GrantQuery, reason string) (RevocationPage, error) {
	return a.ledger.RevokeGrants(ctx, q, reason)
}

// Consents returns the configured consent store or the local store for administration.
func (a *Admin) Consents() ConsentStore {
	if a.consents != nil {
		return a.consents
	}
	return a.ledger.ConsentStore()
}

// DeliverLogoutJobs processes at most limit pending back-channel notifications.
func (a *Admin) DeliverLogoutJobs(ctx context.Context, limit int, notify NotifyLogout) (LogoutDeliveryReport, error) {
	return a.ledger.DeliverLogoutJobs(ctx, limit, notify)
}

// Worker creates an independent scheduler. Use Run or schedule RunOnce yourself.
func (a *Admin) Worker(cfg WorkerConfig) (*Worker, error) {
	if a == nil {
		return nil, ErrInvalid
	}
	w, err := a.ledger.Worker(cfg)
	if err != nil {
		return nil, err
	}
	return &Worker{runner: w}, nil
}

// ErrExternalRegistry means registrations must be managed by the selected directory.
var ErrExternalRegistry = errors.New("authxly: registration owned by external directory")

func (a *Admin) Outbox() *Outbox           { return &Outbox{a.ledger} }
func (a *Admin) Maintenance() *Maintenance { return &Maintenance{a.ledger} }
