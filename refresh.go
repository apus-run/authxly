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
	FamilyID              string
	SessionRef            string
	Payload               []byte
	Offline               bool
	OfflineSurvivesLogout bool
}

type refreshFamily struct {
	Code                  string
	Binding               binding
	Ref                   string
	Payload               []byte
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

// PublishWithRefresh atomically consumes an authorization code, publishes an
// access token, and creates an independent refresh token family with its first
// single-use refresh token.
func (l Ledger) PublishWithRefresh(c context.Context, codeHash, ref, accessHash, familyID, refreshHash string, offline, offlineSurvivesLogout bool, refreshTTL time.Duration) (bool, error) {
	if codeHash == "" || ref == "" || accessHash == "" || familyID == "" || refreshHash == "" || refreshTTL <= 0 {
		return false, ErrDenied
	}
	issued := false
	e := Update(c, l.Store, func(t Tx) error {
		now := l.now()
		var g grant
		ok, e := load(c, t.Get, "g/"+codeHash, &g)
		if !ok || g.Ref != ref || g.Revoked || !now.Before(g.Expires) {
			return e
		}
		if valid, e := g.Binding.current(c, t.Get); !valid {
			return e
		}
		if b, e := blocked(c, t.Get, ref); b {
			return e
		}
		if g.Used {
			g.Revoked = true
			if e = put(c, t, "g/"+codeHash, g); e != nil {
				return e
			}
			if e = create(c, t, "e/"+codeHash+"/reuse", true); e != nil {
				return e
			}
			return l.emit(c, t, EventCodeReused, codeHash, now)
		}
		g.Used = true
		if e = put(c, t, "g/"+codeHash, g); e != nil {
			return e
		}
		famExp := now.Add(refreshTTL)
		fam := refreshFamily{
			Code:                  codeHash,
			Binding:               g.Binding,
			Ref:                   ref,
			Payload:               slices.Clone(g.Payload),
			Current:               refreshHash,
			Offline:               offline,
			OfflineSurvivesLogout: offline && offlineSurvivesLogout,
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
		if e = create(c, t, "t/"+accessHash, token{Code: codeHash, Family: familyID, Expires: now.Add(599 * time.Second)}); e != nil {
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

// PeekRefresh performs a read-only lookup of a refresh token before rotation.
// When reused is true, the caller must verify client ownership before invoking
// RotateRefresh so an unowned client cannot trigger family revocation.
func (l Ledger) PeekRefresh(c context.Context, refreshHash string) (RefreshGrant, bool, bool, error) {
	if refreshHash == "" {
		return RefreshGrant{}, false, false, nil
	}
	var out RefreshGrant
	var reused, found bool
	err := view(c, l.Store, func(get func(context.Context, string) ([]byte, error)) error {
		now := l.now()
		var rt refreshToken
		ok, e := load(c, get, "rt/"+refreshHash, &rt)
		if e != nil || !ok {
			return e
		}
		var rf refreshFamily
		ok, e = load(c, get, "rf/"+rt.Family, &rf)
		if e != nil || !ok {
			return e
		}
		found = true
		out = RefreshGrant{
			FamilyID:              rt.Family,
			SessionRef:            rf.Ref,
			Payload:               slices.Clone(rf.Payload),
			Offline:               rf.Offline,
			OfflineSurvivesLogout: rf.Offline && rf.OfflineSurvivesLogout,
		}
		if rt.Used || rf.Current != refreshHash {
			reused = true
			return nil
		}
		if rf.Revoked || !now.Before(rt.Expires) || !now.Before(rf.Expires) {
			found = false
			out = RefreshGrant{}
			return nil
		}
		if valid, e := rf.Binding.current(c, get); e != nil || !valid {
			found = false
			out = RefreshGrant{}
			return e
		}
		var g grant
		gok, e := load(c, get, "g/"+rf.Code, &g)
		if e != nil {
			return e
		}
		if gok && g.Revoked {
			found = false
			out = RefreshGrant{}
			return nil
		}
		if b, e := blocked(c, get, rf.Ref); e != nil || (b && !(rf.Offline && rf.OfflineSurvivesLogout)) {
			found = false
			out = RefreshGrant{}
			return e
		}
		return nil
	})
	if err != nil {
		return RefreshGrant{}, false, false, err
	}
	return out, reused, found, nil
}

// RotateRefresh atomically rotates a single-use refresh token and issues a new
// access token within the same family. If an already-used or superseded refresh
// token is presented by its owning client (owns returns true), the entire family
// is revoked and EventRefreshReused is emitted.
// owns must be a pure in-memory check; do not call the store from inside it.
func (l Ledger) RotateRefresh(c context.Context, oldRefreshHash, newRefreshHash, newAccessHash string, refreshTTL time.Duration, owns func([]byte) bool) (RefreshGrant, bool, error) {
	if oldRefreshHash == "" || newRefreshHash == "" || newAccessHash == "" || refreshTTL <= 0 || owns == nil {
		return RefreshGrant{}, false, ErrDenied
	}
	var out RefreshGrant
	rotated := false
	err := Update(c, l.Store, func(t Tx) error {
		now := l.now()
		var rt refreshToken
		ok, e := load(c, t.Get, "rt/"+oldRefreshHash, &rt)
		if e != nil || !ok {
			return e
		}
		var rf refreshFamily
		ok, e = load(c, t.Get, "rf/"+rt.Family, &rf)
		if e != nil || !ok || !owns(rf.Payload) {
			return e
		}
		if rt.Used || rf.Current != oldRefreshHash {
			if !rf.Revoked {
				rf.Revoked = true
				if e = put(c, t, "rf/"+rt.Family, rf); e != nil {
					return e
				}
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
		if rf.Revoked || !now.Before(rt.Expires) || !now.Before(rf.Expires) {
			return nil
		}
		if valid, e := rf.Binding.current(c, t.Get); e != nil || !valid {
			return e
		}
		var g grant
		gok, e := load(c, t.Get, "g/"+rf.Code, &g)
		if e != nil {
			return e
		}
		if gok && g.Revoked {
			return nil
		}
		if b, e := blocked(c, t.Get, rf.Ref); e != nil || (b && !(rf.Offline && rf.OfflineSurvivesLogout)) {
			return e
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
		if e = create(c, t, "t/"+newAccessHash, token{Code: rf.Code, Family: rt.Family, Expires: now.Add(599 * time.Second)}); e != nil {
			return e
		}
		if e = enqueue(c, t, "t", newAccessHash, now.Add(600*time.Second)); e != nil {
			return e
		}
		if e = l.emit(c, t, EventRefreshRotated, rt.Family, now); e != nil {
			return e
		}
		out = RefreshGrant{
			FamilyID:              rt.Family,
			SessionRef:            rf.Ref,
			Payload:               slices.Clone(rf.Payload),
			Offline:               rf.Offline,
			OfflineSurvivesLogout: rf.Offline && rf.OfflineSurvivesLogout,
		}
		rotated = true
		return nil
	})
	return out, rotated && err == nil, err
}

// InspectRefreshToken reads one live refresh token binding.
// The caller must still recheck policy (and session liveness unless offline survives logout).
func (l Ledger) InspectRefreshToken(c context.Context, refreshHash string) (RefreshGrant, time.Time, error) {
	if refreshHash == "" {
		return RefreshGrant{}, time.Time{}, nil
	}
	var out RefreshGrant
	var expiry time.Time
	err := view(c, l.Store, func(get func(context.Context, string) ([]byte, error)) error {
		now := l.now()
		var rt refreshToken
		ok, e := load(c, get, "rt/"+refreshHash, &rt)
		if e != nil || !ok || rt.Used || !now.Before(rt.Expires) {
			return e
		}
		var rf refreshFamily
		ok, e = load(c, get, "rf/"+rt.Family, &rf)
		if e != nil || !ok || rf.Revoked || rf.Current != refreshHash || !now.Before(rf.Expires) {
			return e
		}
		if valid, e := rf.Binding.current(c, get); e != nil || !valid {
			return e
		}
		var g grant
		gok, e := load(c, get, "g/"+rf.Code, &g)
		if e != nil {
			return e
		}
		if gok && g.Revoked {
			return nil
		}
		if b, e := blocked(c, get, rf.Ref); e != nil || (b && !(rf.Offline && rf.OfflineSurvivesLogout)) {
			return e
		}
		out = RefreshGrant{
			FamilyID:              rt.Family,
			SessionRef:            rf.Ref,
			Payload:               slices.Clone(rf.Payload),
			Offline:               rf.Offline,
			OfflineSurvivesLogout: rf.Offline && rf.OfflineSurvivesLogout,
		}
		expiry = rt.Expires
		return nil
	})
	if err != nil {
		return RefreshGrant{}, time.Time{}, err
	}
	return out, expiry, nil
}

// RevokeRefreshToken conditionally revokes the entire refresh token family owned
// by the authenticated client. Unknown, expired, already-revoked, or unowned
// tokens are silent no-ops. owns must be a pure in-memory check.
func (l Ledger) RevokeRefreshToken(c context.Context, refreshHash string, owns func([]byte) bool) error {
	if refreshHash == "" || owns == nil {
		return ErrDenied
	}
	return Update(c, l.Store, func(t Tx) error {
		now := l.now()
		var rt refreshToken
		ok, e := load(c, t.Get, "rt/"+refreshHash, &rt)
		if e != nil || !ok {
			return e
		}
		var rf refreshFamily
		ok, e = load(c, t.Get, "rf/"+rt.Family, &rf)
		if e != nil || !ok || rf.Revoked || !owns(rf.Payload) {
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
