package authxly

import (
	"context"
	"fmt"
	"time"

	"github.com/apus-run/authxly/internal/check"
	"github.com/apus-run/authxly/internal/ledger"
)

// Admin manages one issuer's local state without exposing protocol issuance.
// Use a separate store namespace per tenant, issuer and engine.
type Admin struct{ ledger ledger.Ledger }

// NewAdmin binds management and background work to the same issuer and store.
// For an external client directory, manage registrations in that directory.
func NewAdmin(issuer string, store Store) (*Admin, error) {
	_, err := ParseIssuer(issuer)
	if err != nil || check.Nil(store) {
		return nil, fmt.Errorf("authxly: canonical HTTPS issuer and store required: %w", ErrInvalid)
	}
	return &Admin{ledger: ledger.Ledger{Issuer: issuer, Store: store}}, nil
}

// Clients returns the local registry for use by the protocol handler.
func (a *Admin) Clients() ClientRegistry { return ledger.LocalClients(a.ledger.Store) }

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

// RevokeClientGrants permanently invalidates a local client's credentials
// and pending authorizations without scanning the grant index.
func (a *Admin) RevokeClientGrants(ctx context.Context, id ClientID) error {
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

// DeliverOrdered stops on the first failed or unavailable head event.
func (a *Admin) DeliverOrdered(ctx context.Context, limit int, deliver Deliver) (int, error) {
	return a.ledger.DeliverEvents(ctx, limit, deliver)
}

// Consents returns this issuer's local remembered decisions.
func (a *Admin) Consents() ConsentStore { return a.ledger.ConsentStore() }

// DeliverLogoutJobs processes at most limit pending back-channel notifications.
func (a *Admin) DeliverLogoutJobs(ctx context.Context, limit int, notify NotifyLogout) (LogoutDeliveryReport, error) {
	return a.ledger.DeliverLogoutJobs(ctx, limit, notify)
}

// SetEventRecording controls new outbox entries for this entire store
// partition. Existing events and required logout work are unaffected.
func (a *Admin) SetEventRecording(ctx context.Context, enabled bool) error {
	return a.ledger.SetEventRecording(ctx, enabled)
}

// Outbox reads both queue sizes from one snapshot.
func (a *Admin) Outbox(ctx context.Context) (OutboxStatus, error) {
	return a.ledger.Outbox(ctx)
}

// DeadLetter returns the first quarantined event or ErrNotFound.
func (a *Admin) DeadLetter(ctx context.Context) (DeadLetter, error) {
	return a.ledger.DeadLetter(ctx)
}

// Requeue moves the expected dead-letter head to the live tail atomically.
// The event ID is unchanged and its retry budget starts over.
func (a *Admin) Requeue(ctx context.Context, id string) error {
	return a.ledger.Requeue(ctx, id)
}

// Discard permanently removes the expected dead-letter head. A successful
// commit emits outbox.discard to the store observer or the default logger.
func (a *Admin) Discard(ctx context.Context, id string) error {
	return a.ledger.Discard(ctx, id)
}

// Worker creates an independent scheduler. Use Run or schedule RunOnce yourself.
func (a *Admin) Worker(cfg WorkerConfig) (*Worker, error) {
	if a == nil {
		return nil, ErrInvalid
	}
	return a.ledger.Worker(cfg)
}

// Backfill repairs a known legacy record while writers are offline.
func (a *Admin) Backfill(ctx context.Context, kind, id string) error {
	return a.ledger.Backfill(ctx, kind, id)
}

// Reclaim archives a receipt or session barrier after its retention deadline.
func (a *Admin) Reclaim(ctx context.Context, kind, id string, after time.Time) error {
	return a.ledger.Reclaim(ctx, kind, id, after)
}
