package ledger

import (
	"context"
	"errors"
	"time"

	"github.com/apus-run/authxly/model"
	"github.com/apus-run/authxly/store"
)

// RefreshGrant describes the persisted metadata of a refresh token family.
type RefreshGrant struct{ model.Grant }

// RefreshIssue binds the initial credentials to a specific grant and session.
type RefreshIssue struct {
	GrantID                        model.GrantID
	SessionRef                     model.SessionRef
	FamilyID                       model.FamilyID
	AccessHash, RefreshHash        string
	Offline, OfflineSurvivesLogout bool
	TTL                            time.Duration
}

// PublishWithRefresh activates one rotation chain under the original grant.
func (l Ledger) PublishWithRefresh(ctx context.Context, in RefreshIssue) (bool, error) {
	if in.FamilyID == "" || in.RefreshHash == "" || in.TTL <= 0 {
		return false, model.ErrDenied
	}
	return l.publish(ctx, in)
}

func issueRefresh(ctx context.Context, tx store.Tx, g model.Grant, id model.Digest, now time.Time, ttl time.Duration) error {
	expiry := now.Add(ttl)
	if expiry.After(g.ExpiresAt) {
		expiry = g.ExpiresAt
	}
	return tx.CreateToken(ctx, model.Token{
		Digest:      id,
		Kind:        model.KindRefresh,
		GrantID:     g.ID,
		Audience:    g.Audience,
		Scopes:      g.Scopes,
		IssuedAt:    now,
		ExpiresAt:   expiry,
		RetainUntil: g.ExpiresAt,
	})
}

func (l Ledger) lookupRefresh(ctx context.Context, hash string) (RefreshGrant, time.Time, bool, error) {
	tok, g, err := l.lookup(ctx, model.Digest(hash), model.KindRefresh)
	return RefreshGrant{g}, tok.ExpiresAt, !tok.UsedAt.IsZero(), err
}

// PeekRefresh performs a read-only lookup of a refresh token before rotation.
// When reused is true, the caller must verify client ownership before invoking
// RotateRefresh so an unowned client cannot trigger family revocation.
func (l Ledger) PeekRefresh(c context.Context, refreshHash string) (RefreshGrant, bool, bool, error) {
	out, _, reused, err := l.lookupRefresh(c, refreshHash)
	return out, reused, out.FamilyID != "", err
}

// Rotation selects an effective scope subset. Nil inherits the family grant.
type Rotation struct {
	RefreshHash, NextRefreshHash, AccessHash string
	ClientID                                 model.ClientID
	Scopes                                   []string
	TTL                                      time.Duration
}

// RotateRefresh consumes one refresh credential. Reuse by its owner revokes the family.
func (l Ledger) RotateRefresh(c context.Context, in Rotation) (RefreshGrant, bool, error) {
	oldRefreshHash, newRefreshHash, newAccessHash, refreshTTL := in.RefreshHash, in.NextRefreshHash, in.AccessHash, in.TTL
	if oldRefreshHash == "" || newRefreshHash == "" || newAccessHash == "" || refreshTTL <= 0 || in.ClientID == "" {
		return RefreshGrant{}, false, model.ErrDenied
	}
	if l.external() {
		rg, _, found, err := l.PeekRefresh(c, oldRefreshHash)
		if err != nil || !found || rg.ClientID != in.ClientID {
			return RefreshGrant{}, false, err
		}
	}
	var out RefreshGrant
	rotated := false
	err := l.Store.Update(c, func(t store.Tx) error {
		rotated = false
		out = RefreshGrant{}
		now := l.now()
		rt, g, e := l.resolve(c, &tokenSnapshot{reader: t, now: now}, model.Digest(oldRefreshHash), model.KindRefresh)
		if e != nil || g.ID == "" || g.ClientID != in.ClientID {
			return e
		}
		if !rt.UsedAt.IsZero() {
			return l.revoke(c, t, g, now, model.EventRefreshReused, string(g.FamilyID))
		}
		scopes := in.Scopes
		if scopes == nil {
			scopes = g.Scopes
		}
		if !model.ScopeSubset(scopes, g.Scopes) {
			return model.ErrDenied
		}
		if e = t.ConsumeToken(c, rt.Digest, now); e != nil {
			return e
		}
		if e = issueRefresh(c, t, g, model.Digest(newRefreshHash), now, refreshTTL); e != nil {
			return e
		}
		if e = issueAccess(c, t, g, model.Digest(newAccessHash), scopes, now, 599*time.Second); e != nil {
			return e
		}
		if e = l.emit(c, t, model.EventRefreshRotated, string(g.FamilyID), now); e != nil {
			return e
		}
		out = RefreshGrant{g}
		rotated = true
		return nil
	})
	if err != nil {
		return RefreshGrant{}, false, err
	}
	return out, rotated, nil
}

// InspectRefreshToken reads one live refresh token binding.
// The caller must still recheck policy (and session liveness unless offline survives logout).
func (l Ledger) InspectRefreshToken(c context.Context, refreshHash string) (RefreshGrant, time.Time, error) {
	out, expiry, reused, err := l.lookupRefresh(c, refreshHash)
	if reused {
		return RefreshGrant{}, time.Time{}, nil
	}
	return out, expiry, err
}

// RevokeRefreshToken conditionally revokes the entire refresh token family owned
// by the authenticated client. Unknown, expired, already-revoked, or unowned
// tokens are silent no-ops. owns must be a pure in-memory check.
func (l Ledger) RevokeRefreshToken(c context.Context, refreshHash string, owns func(model.Grant) bool) error {
	if refreshHash == "" || owns == nil {
		return model.ErrDenied
	}
	return l.Store.Update(c, func(t store.Tx) error {
		now := l.now()
		tok, err := t.Token(c, model.Digest(refreshHash))
		if errors.Is(err, model.ErrNotFound) {
			return nil
		}
		if err != nil || tok.Kind != model.KindRefresh || !now.Before(tok.ExpiresAt) {
			return err
		}
		g, err := t.Grant(c, tok.GrantID)
		if errors.Is(err, model.ErrNotFound) {
			return nil
		}
		if err != nil || g.FamilyID == "" || g.Issuer != l.Issuer || !now.Before(g.ExpiresAt) || !owns(g) {
			return err
		}
		return l.revoke(c, t, g, now, model.EventRefreshRevoked, string(g.FamilyID))
	})
}

// RevokeFamily resolves the stable family alias and revokes its grant.
func (l Ledger) RevokeFamily(ctx context.Context, id string) error {
	if id == "" {
		return model.ErrInvalid
	}
	return l.Store.Update(ctx, func(t store.Tx) error {
		g, err := t.GrantByFamily(ctx, model.FamilyID(id))
		if errors.Is(err, model.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		return l.revoke(ctx, t, g, l.now(), model.EventRefreshRevoked, id)
	})
}
