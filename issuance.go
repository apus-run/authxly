package authxly

import (
	"context"
	"errors"
	"slices"
	"time"
)

// resolve binds every user credential to a live grant in the same snapshot.
// A used code or refresh token is returned so the owner can detect reuse.
func (l Ledger) resolve(ctx context.Context, r Reader, id Digest, kind TokenKind, now time.Time) (Token, Grant, error) {
	tok, err := r.Token(ctx, id)
	if errors.Is(err, ErrNotFound) {
		return Token{}, Grant{}, nil
	}
	if err != nil {
		return Token{}, Grant{}, err
	}
	if tok.Kind != kind || tok.Digest != id || !tok.RevokedAt.IsZero() || !now.Before(tok.ExpiresAt) {
		return Token{}, Grant{}, nil
	}
	g, err := r.Grant(ctx, tok.GrantID)
	if errors.Is(err, ErrNotFound) {
		return Token{}, Grant{}, nil
	}
	if err != nil {
		return Token{}, Grant{}, err
	}
	if g.ID != tok.GrantID || g.Issuer != l.Issuer || !g.RevokedAt.IsZero() || !now.Before(g.Deadline()) {
		return Token{}, Grant{}, nil
	}
	if kind != KindCode && !g.Active(now) || kind == KindRefresh && g.FamilyID == "" {
		return Token{}, Grant{}, nil
	}
	if !g.Standalone && !g.Allows(tok.Audience, tok.Scopes) {
		return Token{}, Grant{}, nil
	}
	if ok, e := l.bindingCurrent(ctx, r, g); !ok || e != nil {
		return Token{}, Grant{}, e
	}
	if kind == KindCode || !g.Offline || !g.OfflineSurvivesLogout {
		if blocked, e := blocked(ctx, r, string(g.SessionRef)); blocked || e != nil {
			return Token{}, Grant{}, e
		}
	}
	return tok, g, nil
}

func (l Ledger) lookup(ctx context.Context, id Digest, kind TokenKind) (Token, Grant, error) {
	var tok Token
	var g Grant
	err := l.Store.View(ctx, func(r Reader) error {
		var err error
		tok, g, err = l.resolve(ctx, r, id, kind, l.now())
		return err
	})
	if err != nil || g.ID == "" {
		return Token{}, Grant{}, err
	}
	if ok, err := l.externalGrantCurrent(ctx, g); !ok || err != nil {
		return Token{}, Grant{}, err
	}
	return tok, g, nil
}

func (l Ledger) CodeGrant(ctx context.Context, id string) (Grant, []byte, error) {
	tok, g, err := l.lookup(ctx, Digest(id), KindCode)
	return g, tok.Payload, err
}

// Publish redeems a code without creating a refresh chain.
func (l Ledger) Publish(ctx context.Context, k, ref, hash string) (bool, error) {
	return l.publish(ctx, RefreshIssue{GrantID: GrantID(k), SessionRef: SessionRef(ref), AccessHash: hash})
}

func (l Ledger) publish(ctx context.Context, in RefreshIssue) (bool, error) {
	if in.GrantID == "" || in.SessionRef == "" || in.AccessHash == "" {
		return false, ErrDenied
	}
	if l.external() {
		if g, _, err := l.CodeGrant(ctx, string(in.GrantID)); err != nil || g.ID == "" {
			return false, err
		}
	}
	issued := false
	err := l.Store.Update(ctx, func(t Tx) error {
		issued = false
		now := l.now()
		code, g, err := l.resolve(ctx, t, Digest(in.GrantID), KindCode, now)
		if err != nil || g.ID != in.GrantID || g.SessionRef != in.SessionRef || !g.Standalone && g.GrantType != GrantTypeAuthorizationCode {
			return err
		}
		if !code.UsedAt.IsZero() {
			return l.revoke(ctx, t, g, now, EventCodeReused, string(g.ID))
		}
		if in.FamilyID != "" && (!g.Refresh || in.Offline && !slices.Contains(g.Scopes, "offline_access")) {
			return ErrDenied
		}
		if err = t.ConsumeToken(ctx, code.Digest, now); err != nil {
			return err
		}
		ttl := 599 * time.Second
		if in.FamilyID != "" {
			ttl = in.TTL
		}
		g.ExpiresAt = now.Add(ttl)
		g.FamilyID = in.FamilyID
		activation := Activation{GrantID: g.ID, At: now, ExpiresAt: g.ExpiresAt, FamilyID: g.FamilyID, Offline: in.Offline, OfflineSurvivesLogout: in.Offline && in.OfflineSurvivesLogout}
		if err = t.ActivateGrant(ctx, activation); err != nil {
			return err
		}
		if err = recordSessionParticipant(ctx, t, g, g.ExpiresAt); err != nil {
			return err
		}
		if g.FamilyID != "" {
			if err = issueRefresh(ctx, t, g, Digest(in.RefreshHash), now, in.TTL); err != nil {
				return err
			}
		}
		if err = issueAccess(ctx, t, g, Digest(in.AccessHash), g.Scopes, now, 599*time.Second); err != nil {
			return err
		}
		if err = l.emit(ctx, t, EventCodeExchanged, in.AccessHash, now); err != nil {
			return err
		}
		if g.FamilyID != "" {
			if err = l.emit(ctx, t, EventRefreshIssued, string(g.FamilyID), now); err != nil {
				return err
			}
		}
		issued = true
		return nil
	})
	return issued && err == nil, err
}

func issueDirect(ctx context.Context, tx Tx, g Grant, id Digest, now time.Time, ttl time.Duration) error {
	g.CreatedAt, g.ActivatedAt, g.ExpiresAt = now, now, now.Add(ttl)
	if err := tx.CreateGrant(ctx, g); err != nil {
		return err
	}
	if g.GrantType == GrantTypeDeviceCode {
		if err := recordSessionParticipant(ctx, tx, g, g.ExpiresAt); err != nil {
			return err
		}
	}
	return issueAccess(ctx, tx, g, id, g.Scopes, now, ttl)
}

func issueAccess(ctx context.Context, tx Tx, g Grant, id Digest, scopes []string, now time.Time, ttl time.Duration) error {
	expiry := now.Add(ttl)
	if expiry.After(g.ExpiresAt) {
		expiry = g.ExpiresAt
	}
	return tx.CreateToken(ctx, Token{Digest: id, Kind: KindAccess, GrantID: g.ID, Audience: g.Audience, Scopes: scopes, IssuedAt: now, ExpiresAt: expiry, RetainUntil: expiry})
}

// InspectAccessToken returns the effective permissions and the original
// grant ceiling from the same snapshot. A missing or inactive token has no ID.
func (l Ledger) InspectAccessToken(ctx context.Context, key string) (AccessToken, error) {
	var out AccessToken
	var parents []Grant
	err := l.Store.View(ctx, func(r Reader) error {
		var err error
		out, parents, err = l.resolveAccess(ctx, r, Digest(key), l.now())
		return err
	})
	if err != nil || out.ID == "" {
		return AccessToken{}, err
	}
	if l.external() {
		for _, g := range append(parents, out.Grant) {
			if ok, err := l.externalGrantCurrent(ctx, g); !ok || err != nil {
				return AccessToken{}, err
			}
		}
	}
	return out, nil
}

// Walk a bounded chain in one snapshot. Parent revocation takes effect
// immediately without a fan-out write or an additional reverse index.
func (l Ledger) resolveAccess(ctx context.Context, r Reader, id Digest, now time.Time) (AccessToken, []Grant, error) {
	tok, g, err := l.resolve(ctx, r, id, KindAccess, now)
	if err != nil || g.ID == "" {
		return AccessToken{}, nil, err
	}
	out := AccessToken{Grant: g, Scopes: tok.Scopes, Expires: tok.ExpiresAt}
	var parents []Grant
	actor := &out.Act
	// Previously issued exchanges without a parent retain their original TTL.
	for g.Parent != (ParentRef{}) {
		p := g.Parent
		if !g.validParent() {
			return AccessToken{}, nil, nil
		}
		t, owner, err := l.resolve(ctx, r, p.TokenHash, KindAccess, now)
		if err != nil || owner.ID != p.GrantID || owner.FamilyID != p.FamilyID || owner.Parent.Depth != p.Depth-1 ||
			owner.Subject != g.Subject || owner.SessionRef != g.SessionRef || tok.ExpiresAt.After(t.ExpiresAt) || !scopeSubset(tok.Scopes, t.Scopes) {
			return AccessToken{}, nil, err
		}
		if p.ActorSubject != "" {
			*actor = &Actor{Subject: p.ActorSubject, ClientID: p.ActorClientID}
			actor = &(*actor).Act
		}
		if l.external() {
			parents = append(parents, owner)
		}
		tok, g = t, owner
	}
	return out, parents, nil
}

func (l Ledger) revoke(ctx context.Context, tx Tx, g Grant, now time.Time, kind, ref string) error {
	if g.Issuer != l.Issuer || !g.RevokedAt.IsZero() {
		return nil
	}
	if err := tx.RevokeGrant(ctx, GrantRevocation{GrantID: g.ID, At: now, Reason: kind}); err != nil {
		return err
	}
	return l.emit(ctx, tx, kind, ref, now)
}

func (l Ledger) RevokeGrant(ctx context.Context, ref string) error {
	if ref == "" {
		return ErrDenied
	}
	return l.Store.Update(ctx, func(t Tx) error {
		g, err := t.Grant(ctx, GrantID(ref))
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		return l.revoke(ctx, t, g, l.now(), EventGrantRevoked, ref)
	})
}

func (l Ledger) RevokeToken(ctx context.Context, hash string, owns func(Grant) bool) error {
	if owns == nil {
		return ErrDenied
	}
	return l.Store.Update(ctx, func(t Tx) error {
		now := l.now()
		tok, err := t.Token(ctx, Digest(hash))
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil || tok.Kind != KindAccess || !tok.RevokedAt.IsZero() || !now.Before(tok.ExpiresAt) {
			return err
		}
		g, err := t.Grant(ctx, tok.GrantID)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil || g.Issuer != l.Issuer || !g.RevokedAt.IsZero() || !owns(g) {
			return err
		}
		if err = t.RevokeToken(ctx, tok.Digest, now); err != nil {
			return err
		}
		return l.emit(ctx, t, EventTokenRevoked, hash, now)
	})
}
