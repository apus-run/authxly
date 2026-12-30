package authxly

import (
	"context"
	"fmt"
	"net/url"

	"github.com/apus-run/authxly/internal/check"
)

// Admin manages one issuer's local state without exposing protocol issuance.
// Use a separate store namespace per tenant, issuer and engine.
type Admin struct{ ledger Ledger }

// NewAdmin binds management and background work to the same issuer and store.
// For an external client directory, manage registrations in that directory.
func NewAdmin(issuer string, store Store) (*Admin, error) {
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || check.Nil(store) {
		return nil, fmt.Errorf("authxly: HTTPS issuer and store required: %w", ErrInvalid)
	}
	return &Admin{ledger: Ledger{Issuer: issuer, Store: store}}, nil
}

// Clients returns the local registry for use by the protocol handler.
func (a *Admin) Clients() ClientRegistry { return a.ledger }

// Client also returns disabled registrations, so an administrator can edit them.
func (a *Admin) Client(ctx context.Context, id ClientID) (Client, error) {
	c, found, err := a.ledger.LookupClient(ctx, string(id))
	if err == nil && !found {
		return Client{}, ErrNotFound
	}
	return c, err
}

// SaveClient creates a registration or replaces its exact revision.
func (a *Admin) SaveClient(ctx context.Context, c Client) (Client, error) {
	return a.ledger.SaveClient(ctx, c)
}
func (a *Admin) SaveClientSecrets(ctx context.Context, id ClientID, secrets []ClientSecret) error {
	return a.ledger.SaveClientSecrets(ctx, string(id), secrets)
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
	return a.ledger.LogoutPending(ctx, string(ref))
}
func (a *Admin) RetryLogout(ctx context.Context, ref SessionRef, end EndSession) error {
	return a.ledger.RetryLogout(ctx, string(ref), end)
}
func (a *Admin) RevokeSubject(ctx context.Context, id SubjectID) error {
	return a.ledger.RevokeSubject(ctx, string(id))
}
func (a *Admin) SetSubjectEnabled(ctx context.Context, id SubjectID, enabled bool) error {
	return a.ledger.SetSubjectEnabled(ctx, string(id), enabled)
}
