package authxly

import (
	"context"
	"crypto/rand"
	"fmt"

	"github.com/apus-run/authxly/internal/check"
)

// Admin manages one issuer's local state without exposing protocol issuance.
// Use a separate store namespace per tenant, issuer and engine.
type Admin struct{ ledger Ledger }

// NewAdmin binds management and background work to the same issuer and store.
// For an external client directory, manage registrations in that directory.
func NewAdmin(issuer string, store Store) (*Admin, error) {
	_, err := ParseIssuer(issuer)
	if err != nil || check.Nil(store) {
		return nil, fmt.Errorf("authxly: canonical HTTPS issuer and store required: %w", ErrInvalid)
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

// RevokeClientGrants permanently invalidates a local client's credentials
// and pending authorizations without scanning the grant index.
func (a *Admin) RevokeClientGrants(ctx context.Context, id ClientID) error {
	if id == "" {
		return ErrInvalid
	}
	return a.ledger.Store.Update(ctx, func(tx Tx) error {
		v, found, err := clientAt(ctx, tx, string(id), Client{})
		if err != nil {
			return err
		}
		if !found {
			return ErrNotFound
		}
		v.SecurityEpoch, v.Revision = rand.Text(), rand.Text()
		if err := put(ctx, tx, "client/"+string(id), v); err != nil {
			return err
		}
		return a.ledger.emit(ctx, tx, EventClientGrantsRevoked, string(id), a.ledger.now())
	})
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

type RevocationPage struct {
	Revoked int
	Next    string
}

// RevokeGrants revokes one page and appends its events in the same commit.
// Continue with Next until empty. Use RevokeSubject for an immediate barrier.
func (a *Admin) RevokeGrants(ctx context.Context, q GrantQuery, reason string) (RevocationPage, error) {
	var out RevocationPage
	q.Issuer = a.ledger.Issuer
	err := a.ledger.Store.Update(ctx, func(tx Tx) error {
		out = RevocationPage{}
		page, err := tx.Grants(ctx, q)
		if err != nil {
			return err
		}
		now := a.ledger.now()
		for _, g := range page.Grants {
			if !q.Match(g) {
				return ErrConflict
			}
			if !g.RevokedAt.IsZero() || !now.Before(g.Deadline()) {
				continue
			}
			if err := tx.RevokeGrant(ctx, GrantRevocation{GrantID: g.ID, At: now, Reason: reason}); err != nil {
				return err
			}
			if err := a.ledger.emit(ctx, tx, EventGrantRevoked, string(g.ID), now); err != nil {
				return err
			}
			out.Revoked++
		}
		out.Next = page.Next
		return nil
	})
	if err != nil {
		return RevocationPage{}, err
	}
	return out, nil
}
