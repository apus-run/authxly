package authxly

import (
	"context"
	"errors"
	"time"
)

const (
	defaultOnlineRefreshTTL  = 24 * time.Hour
	defaultOfflineRefreshTTL = 30 * 24 * time.Hour
)

// RefreshConfig enables refresh_token issuance, single-use rotation, and family revocation.
// When nil on Dependencies, refresh_token is disabled and omitted from discovery metadata.
type RefreshConfig struct {
	// OnlineTTL is the maximum lifetime for session-bound refresh tokens (default 24h).
	OnlineTTL time.Duration
	// OfflineTTL is the maximum lifetime for offline_access refresh tokens (default 30 days).
	OfflineTTL time.Duration
	// OfflineSurvivesLogout controls whether offline_access refresh tokens and their
	// derived access tokens remain valid after central session logout (RevokeSession / EndSession).
	// Online refresh tokens are always invalidated by central logout.
	OfflineSurvivesLogout bool
}

// TTL returns the configured refresh family lifetime for online or offline_access grants.
func (c *RefreshConfig) TTL(offline bool) time.Duration {
	if offline {
		if c != nil && c.OfflineTTL > 0 {
			return c.OfflineTTL
		}
		return defaultOfflineRefreshTTL
	}
	if c != nil && c.OnlineTTL > 0 {
		return c.OnlineTTL
	}
	return defaultOnlineRefreshTTL
}

// RefreshGrant describes the persisted metadata of a refresh token family.
type RefreshGrant struct{ Grant }

// BoundRefresh checks authorization for a refresh token or its derived access token.
// Online tokens always verify both host session liveness and policy.
// Offline tokens skip the browser session liveness check only when
// Dependencies.Tokens.Refresh.OfflineSurvivesLogout is explicitly enabled, while still
// enforcing policy, subject/client revisions, and grant/family revocations.
func (h Dependencies) BoundRefresh(ctx context.Context, ref string, a Access, offline bool) error {
	if offline && h.Tokens.Refresh != nil && h.Tokens.Refresh.OfflineSurvivesLogout {
		return Check(ctx, h.Browser.Policy, a)
	}
	return h.Bound(ctx, ref, a)
}

// RefreshIssue binds the initial credentials to a specific grant and session.
type RefreshIssue struct {
	GrantID                        GrantID
	SessionRef                     SessionRef
	FamilyID                       FamilyID
	AccessHash, RefreshHash        string
	Offline, OfflineSurvivesLogout bool
	TTL                            time.Duration
}

// PublishWithRefresh activates one rotation chain under the original grant.
func (l Ledger) PublishWithRefresh(ctx context.Context, in RefreshIssue) (bool, error) {
	if in.FamilyID == "" || in.RefreshHash == "" || in.TTL <= 0 {
		return false, ErrDenied
	}
	return l.publish(ctx, in)
}

func issueRefresh(ctx context.Context, tx Tx, g Grant, id Digest, now time.Time, ttl time.Duration) error {
	expiry := now.Add(ttl)
	if expiry.After(g.ExpiresAt) {
		expiry = g.ExpiresAt
	}
	return tx.CreateToken(ctx, Token{Digest: id, Kind: KindRefresh, GrantID: g.ID, Audience: g.Audience, Scopes: g.Scopes, IssuedAt: now, ExpiresAt: expiry, RetainUntil: g.ExpiresAt})
}

func (l Ledger) lookupRefresh(ctx context.Context, hash string) (RefreshGrant, time.Time, bool, error) {
	tok, g, err := l.lookup(ctx, Digest(hash), KindRefresh)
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
	ClientID                                 ClientID
	Scopes                                   []string
	TTL                                      time.Duration
}

// RotateRefresh consumes one refresh credential. Reuse by its owner revokes the family.
func (l Ledger) RotateRefresh(c context.Context, in Rotation) (RefreshGrant, bool, error) {
	oldRefreshHash, newRefreshHash, newAccessHash, refreshTTL := in.RefreshHash, in.NextRefreshHash, in.AccessHash, in.TTL
	if oldRefreshHash == "" || newRefreshHash == "" || newAccessHash == "" || refreshTTL <= 0 || in.ClientID == "" {
		return RefreshGrant{}, false, ErrDenied
	}
	if l.external() {
		rg, _, found, err := l.PeekRefresh(c, oldRefreshHash)
		if err != nil || !found || rg.ClientID != in.ClientID {
			return RefreshGrant{}, false, err
		}
	}
	var out RefreshGrant
	rotated := false
	err := l.Store.Update(c, func(t Tx) error {
		rotated = false
		out = RefreshGrant{}
		now := l.now()
		rt, g, e := l.resolve(c, t, Digest(oldRefreshHash), KindRefresh, now)
		if e != nil || g.ID == "" || g.ClientID != in.ClientID {
			return e
		}
		if !rt.UsedAt.IsZero() {
			return l.revoke(c, t, g, now, EventRefreshReused, string(g.FamilyID))
		}
		scopes := in.Scopes
		if scopes == nil {
			scopes = g.Scopes
		}
		if !scopeSubset(scopes, g.Scopes) {
			return ErrDenied
		}
		if e = t.ConsumeToken(c, rt.Digest, now); e != nil {
			return e
		}
		if e = issueRefresh(c, t, g, Digest(newRefreshHash), now, refreshTTL); e != nil {
			return e
		}
		if e = issueAccess(c, t, g, Digest(newAccessHash), scopes, now, 599*time.Second); e != nil {
			return e
		}
		if e = l.emit(c, t, EventRefreshRotated, string(g.FamilyID), now); e != nil {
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
func (l Ledger) RevokeRefreshToken(c context.Context, refreshHash string, owns func(Grant) bool) error {
	if refreshHash == "" || owns == nil {
		return ErrDenied
	}
	return l.Store.Update(c, func(t Tx) error {
		now := l.now()
		tok, err := t.Token(c, Digest(refreshHash))
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil || tok.Kind != KindRefresh || !now.Before(tok.ExpiresAt) {
			return err
		}
		g, err := t.Grant(c, tok.GrantID)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil || g.FamilyID == "" || g.Issuer != l.Issuer || !now.Before(g.ExpiresAt) || !owns(g) {
			return err
		}
		return l.revoke(c, t, g, now, EventRefreshRevoked, string(g.FamilyID))
	})
}

// RevokeFamily resolves the stable family alias and revokes its grant.
func (l Ledger) RevokeFamily(ctx context.Context, id string) error {
	if id == "" {
		return ErrDenied
	}
	return l.Store.Update(ctx, func(t Tx) error {
		g, err := t.GrantByFamily(ctx, FamilyID(id))
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		return l.revoke(ctx, t, g, l.now(), EventRefreshRevoked, id)
	})
}
