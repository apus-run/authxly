package authxly

import (
	"context"
	"slices"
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
type RefreshGrant struct {
	Grant
	FamilyID              FamilyID
	Offline               bool
	OfflineSurvivesLogout bool
}

type refreshFamily struct {
	Code                  string
	Binding               binding
	Ref                   string
	Current               string
	Offline               bool
	OfflineSurvivesLogout bool
	Revoked               bool
	Expires               time.Time
}

type refreshToken struct {
	Family  string
	Used    bool
	Expires time.Time
}

func (l Ledger) familyActive(c context.Context, get getter, rf refreshFamily, now time.Time) (bool, error) {
	if rf.Revoked || !rf.Binding.Refresh || !now.Before(rf.Expires) {
		return false, nil
	}
	if valid, err := l.bindingCurrent(c, get, rf.Binding); err != nil || !valid {
		return false, err
	}
	// Pre-upgrade grants had no family link. Their durable receipts still
	// apply after the short-lived grant has been collected.
	var g grant
	if ok, err := load(c, get, "g/"+rf.Code, &g); err != nil || g.Revoked {
		return false, err
	} else if !ok {
		if revoked, err := grantRevocation(c, get, rf.Code); err != nil || revoked {
			return false, err
		}
	}
	if rf.Offline && rf.OfflineSurvivesLogout {
		return true, nil
	}
	b, err := blocked(c, get, rf.Ref)
	return !b && err == nil, err
}

// BoundRefresh checks authorization for a refresh token or its derived access token.
// Online tokens always verify both host session liveness and policy.
// Offline tokens skip the browser session liveness check only when
// Dependencies.Refresh.OfflineSurvivesLogout is explicitly enabled, while still
// enforcing policy, subject/client revisions, and grant/family revocations.
func (h Dependencies) BoundRefresh(ctx context.Context, ref string, a Access, offline bool) error {
	if offline && h.Refresh != nil && h.Refresh.OfflineSurvivesLogout {
		return Check(ctx, h.Policy, a)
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

// PublishWithRefresh atomically consumes an authorization code, publishes an
// access token, and creates an independent refresh token family with its first
// single-use refresh token.
func (l Ledger) PublishWithRefresh(c context.Context, in RefreshIssue) (bool, error) {
	codeHash, ref, familyID := string(in.GrantID), string(in.SessionRef), string(in.FamilyID)
	accessHash, refreshHash := in.AccessHash, in.RefreshHash
	if codeHash == "" || ref == "" || accessHash == "" || familyID == "" || refreshHash == "" || in.TTL <= 0 {
		return false, ErrDenied
	}
	if l.external() {
		g, _, err := l.CodeGrant(c, codeHash)
		if err != nil || g.ID == "" {
			return false, err
		}
	}
	issued := false
	e := Update(c, l.Store, func(t Tx) error {
		now := l.now()
		g, ok, e := l.consumeCode(c, t, codeHash, ref, now)
		if !ok {
			return e
		}
		if !g.Binding.Refresh || in.Offline && !slices.Contains(g.Binding.Scopes, "offline_access") {
			return ErrDenied
		}
		if e = create(c, t, "gf/"+codeHash, familyID); e != nil {
			return e
		}
		famExp := now.Add(in.TTL)
		fam := refreshFamily{
			Code:                  codeHash,
			Binding:               g.Binding,
			Ref:                   ref,
			Current:               refreshHash,
			Offline:               in.Offline,
			OfflineSurvivesLogout: in.Offline && in.OfflineSurvivesLogout,
			Expires:               famExp,
		}
		if e = create(c, t, "rf/"+familyID, fam); e != nil {
			return e
		}
		if e = enqueue(c, t, "rf", familyID, famExp); e != nil {
			return e
		}
		if e = create(c, t, "rt/"+refreshHash, refreshToken{Family: familyID, Expires: famExp}); e != nil {
			return e
		}
		if e = enqueue(c, t, "rt", refreshHash, famExp); e != nil {
			return e
		}
		if e = create(c, t, "t/"+accessHash, token{Code: codeHash, Family: familyID, Audience: g.Binding.Audience, Scopes: g.Binding.Scopes, Expires: now.Add(599 * time.Second)}); e != nil {
			return e
		}
		if e = enqueue(c, t, "t", accessHash, now.Add(600*time.Second)); e != nil {
			return e
		}
		if e = l.emit(c, t, EventCodeExchanged, accessHash, now); e != nil {
			return e
		}
		if e = l.emit(c, t, EventRefreshIssued, familyID, now); e != nil {
			return e
		}
		issued = true
		return create(c, t, "e/"+codeHash+"/issued", true)
	})
	return issued && e == nil, e
}

func (rf refreshFamily) grant(id string) RefreshGrant {
	return RefreshGrant{
		Grant: rf.Binding.Grant, FamilyID: FamilyID(id),
		Offline: rf.Offline, OfflineSurvivesLogout: rf.Offline && rf.OfflineSurvivesLogout,
	}
}

// Both lookups apply the same expiry and revocation checks before reporting
// reuse. Cleanup timing must not decide whether a credential is actionable.
func (l Ledger) lookupRefresh(c context.Context, hash string) (RefreshGrant, time.Time, bool, error) {
	if hash == "" {
		return RefreshGrant{}, time.Time{}, false, nil
	}
	var out RefreshGrant
	var expiry time.Time
	var reused bool
	err := view(c, l.Store, func(get func(context.Context, string) ([]byte, error)) error {
		now := l.now()
		var rt refreshToken
		if ok, err := load(c, get, "rt/"+hash, &rt); err != nil || !ok || !now.Before(rt.Expires) {
			return err
		}
		var rf refreshFamily
		if ok, err := load(c, get, "rf/"+rt.Family, &rf); err != nil || !ok {
			return err
		}
		if valid, err := l.familyActive(c, get, rf, now); !valid {
			return err
		}
		out = rf.grant(rt.Family)
		expiry = rt.Expires
		reused = rt.Used || rf.Current != hash
		return nil
	})
	if err != nil {
		return RefreshGrant{}, time.Time{}, false, err
	}
	if out.FamilyID != "" {
		if valid, err := l.externalGrantCurrent(c, out.Grant); !valid {
			return RefreshGrant{}, time.Time{}, false, err
		}
	}
	return out, expiry, reused, nil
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
	err := Update(c, l.Store, func(t Tx) error {
		now := l.now()
		var rt refreshToken
		ok, e := load(c, t.Get, "rt/"+oldRefreshHash, &rt)
		if e != nil || !ok || !now.Before(rt.Expires) {
			return e
		}
		var rf refreshFamily
		ok, e = load(c, t.Get, "rf/"+rt.Family, &rf)
		if e != nil || !ok || rf.Binding.ClientID != in.ClientID || rf.Binding.Issuer != l.Issuer {
			return e
		}
		if valid, err := l.familyActive(c, t.Get, rf, now); !valid {
			return err
		}
		if rt.Used || rf.Current != oldRefreshHash {
			rf.Revoked = true
			if e = put(c, t, "rf/"+rt.Family, rf); e != nil {
				return e
			}
			var g grant
			gok, e := load(c, t.Get, "g/"+rf.Code, &g)
			if e != nil {
				return e
			}
			if gok && !g.Revoked {
				g.Revoked = true
				if e = put(c, t, "g/"+rf.Code, g); e != nil {
					return e
				}
			}
			return l.emit(c, t, EventRefreshReused, rt.Family, now)
		}
		scopes := in.Scopes
		if scopes == nil {
			scopes = rf.Binding.Scopes
		}
		if !scopeSubset(scopes, rf.Binding.Scopes) {
			return ErrDenied
		}
		rt.Used = true
		if e = put(c, t, "rt/"+oldRefreshHash, rt); e != nil {
			return e
		}
		newExp := now.Add(refreshTTL)
		if newExp.After(rf.Expires) {
			newExp = rf.Expires
		}
		if e = create(c, t, "rt/"+newRefreshHash, refreshToken{Family: rt.Family, Expires: newExp}); e != nil {
			return e
		}
		if e = enqueue(c, t, "rt", newRefreshHash, newExp); e != nil {
			return e
		}
		rf.Current = newRefreshHash
		if e = put(c, t, "rf/"+rt.Family, rf); e != nil {
			return e
		}
		if e = create(c, t, "t/"+newAccessHash, token{Code: rf.Code, Family: rt.Family, Audience: rf.Binding.Audience, Scopes: scopes, Expires: now.Add(599 * time.Second)}); e != nil {
			return e
		}
		if e = enqueue(c, t, "t", newAccessHash, now.Add(600*time.Second)); e != nil {
			return e
		}
		if e = l.emit(c, t, EventRefreshRotated, rt.Family, now); e != nil {
			return e
		}
		out = rf.grant(rt.Family)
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
	return Update(c, l.Store, func(t Tx) error {
		now := l.now()
		var rt refreshToken
		ok, e := load(c, t.Get, "rt/"+refreshHash, &rt)
		if e != nil || !ok || !now.Before(rt.Expires) {
			return e
		}
		var rf refreshFamily
		ok, e = load(c, t.Get, "rf/"+rt.Family, &rf)
		if e != nil || !ok || rf.Revoked || !now.Before(rf.Expires) || rf.Binding.Issuer != l.Issuer || !owns(rf.Binding.Grant) {
			return e
		}
		rf.Revoked = true
		if e = put(c, t, "rf/"+rt.Family, rf); e != nil {
			return e
		}
		return l.emit(c, t, EventRefreshRevoked, rt.Family, now)
	})
}

// RevokeFamily atomically revokes a refresh token family by its internal family ID.
// Unknown or already-revoked families are idempotent no-ops.
func (l Ledger) RevokeFamily(c context.Context, familyID string) error {
	if familyID == "" {
		return ErrDenied
	}
	return Update(c, l.Store, func(t Tx) error {
		var rf refreshFamily
		ok, e := load(c, t.Get, "rf/"+familyID, &rf)
		if e != nil || !ok || rf.Revoked {
			return e
		}
		rf.Revoked = true
		if e = put(c, t, "rf/"+familyID, rf); e != nil {
			return e
		}
		return l.emit(c, t, EventRefreshRevoked, familyID, l.now())
	})
}
