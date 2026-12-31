package ledger

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/apus-run/authxly/model"
	"github.com/apus-run/authxly/store"
)

// resolve binds every user credential to a live grant in the same snapshot.
// A used code or refresh token is returned so the owner can detect reuse.
func (l Ledger) resolve(ctx context.Context, r store.Reader, id model.Digest, kind model.TokenKind, now time.Time) (model.Token, model.Grant, error) {
	tok, err := r.Token(ctx, id)
	if errors.Is(err, model.ErrNotFound) {
		return model.Token{}, model.Grant{}, nil
	}
	if err != nil {
		return model.Token{}, model.Grant{}, err
	}
	if tok.Kind != kind || tok.Digest != id || !tok.RevokedAt.IsZero() || !now.Before(tok.ExpiresAt) {
		return model.Token{}, model.Grant{}, nil
	}
	g, err := r.Grant(ctx, tok.GrantID)
	if errors.Is(err, model.ErrNotFound) {
		return model.Token{}, model.Grant{}, nil
	}
	if err != nil {
		return model.Token{}, model.Grant{}, err
	}
	if g.ID != tok.GrantID || g.Issuer != l.Issuer || !g.RevokedAt.IsZero() || !now.Before(g.Deadline()) {
		return model.Token{}, model.Grant{}, nil
	}
	if kind != model.KindCode && !g.Active(now) || kind == model.KindRefresh && g.FamilyID == "" {
		return model.Token{}, model.Grant{}, nil
	}
	if !g.Standalone && !g.Allows(tok.Audience, tok.Scopes) {
		return model.Token{}, model.Grant{}, nil
	}
	if ok, e := l.bindingCurrent(ctx, r, g); !ok || e != nil {
		return model.Token{}, model.Grant{}, e
	}
	if kind == model.KindCode || !g.Offline || !g.OfflineSurvivesLogout {
		if blocked, e := blocked(ctx, r, string(g.SessionRef)); blocked || e != nil {
			return model.Token{}, model.Grant{}, e
		}
	}
	return tok, g, nil
}

func (l Ledger) lookup(ctx context.Context, id model.Digest, kind model.TokenKind) (model.Token, model.Grant, error) {
	var tok model.Token
	var g model.Grant
	err := l.Store.View(ctx, func(r store.Reader) error {
		var err error
		tok, g, err = l.resolve(ctx, r, id, kind, l.now())
		return err
	})
	if err != nil || g.ID == "" {
		return model.Token{}, model.Grant{}, err
	}
	if ok, err := l.externalGrantCurrent(ctx, g); !ok || err != nil {
		return model.Token{}, model.Grant{}, err
	}
	return tok, g, nil
}

func (l Ledger) CodeGrant(ctx context.Context, id string) (model.Grant, []byte, error) {
	tok, g, err := l.lookup(ctx, model.Digest(id), model.KindCode)
	return g, tok.Payload, err
}

// Publish redeems a code without creating a refresh chain.
func (l Ledger) Publish(ctx context.Context, k, ref, hash string) (bool, error) {
	return l.publish(ctx, RefreshIssue{GrantID: model.GrantID(k), SessionRef: model.SessionRef(ref), AccessHash: hash})
}

func (l Ledger) publish(ctx context.Context, in RefreshIssue) (bool, error) {
	if in.GrantID == "" || in.SessionRef == "" || in.AccessHash == "" {
		return false, model.ErrDenied
	}
	if l.external() {
		if g, _, err := l.CodeGrant(ctx, string(in.GrantID)); err != nil || g.ID == "" {
			return false, err
		}
	}
	issued := false
	err := l.Store.Update(ctx, func(t store.Tx) error {
		issued = false
		now := l.now()
		code, g, err := l.resolve(ctx, t, model.Digest(in.GrantID), model.KindCode, now)
		if err != nil || g.ID != in.GrantID || g.SessionRef != in.SessionRef || !g.Standalone && g.GrantType != model.GrantTypeAuthorizationCode {
			return err
		}
		if !code.UsedAt.IsZero() {
			return l.revoke(ctx, t, g, now, model.EventCodeReused, string(g.ID))
		}
		if in.FamilyID != "" && (!g.Refresh || in.Offline && !slices.Contains(g.Scopes, "offline_access")) {
			return model.ErrDenied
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
		activation := model.Activation{
			GrantID:               g.ID,
			At:                    now,
			ExpiresAt:             g.ExpiresAt,
			FamilyID:              g.FamilyID,
			Offline:               in.Offline,
			OfflineSurvivesLogout: in.Offline && in.OfflineSurvivesLogout,
		}
		if err = t.ActivateGrant(ctx, activation); err != nil {
			return err
		}
		if err = recordSessionParticipant(ctx, t, g, g.ExpiresAt); err != nil {
			return err
		}
		if g.FamilyID != "" {
			if err = issueRefresh(ctx, t, g, model.Digest(in.RefreshHash), now, in.TTL); err != nil {
				return err
			}
		}
		if err = issueAccess(ctx, t, g, model.Digest(in.AccessHash), g.Scopes, now, 599*time.Second); err != nil {
			return err
		}
		if err = l.emit(ctx, t, model.EventCodeExchanged, in.AccessHash, now); err != nil {
			return err
		}
		if g.FamilyID != "" {
			if err = l.emit(ctx, t, model.EventRefreshIssued, string(g.FamilyID), now); err != nil {
				return err
			}
		}
		issued = true
		return nil
	})
	return issued && err == nil, err
}

func issueDirect(ctx context.Context, tx store.Tx, g model.Grant, id model.Digest, now time.Time, ttl time.Duration) error {
	g.CreatedAt, g.ActivatedAt, g.ExpiresAt = now, now, now.Add(ttl)
	if err := tx.CreateGrant(ctx, g); err != nil {
		return err
	}
	if g.GrantType == model.GrantTypeDeviceCode {
		if err := recordSessionParticipant(ctx, tx, g, g.ExpiresAt); err != nil {
			return err
		}
	}
	return issueAccess(ctx, tx, g, id, g.Scopes, now, ttl)
}

func issueAccess(ctx context.Context, tx store.Tx, g model.Grant, id model.Digest, scopes []string, now time.Time, ttl time.Duration) error {
	expiry := now.Add(ttl)
	if expiry.After(g.ExpiresAt) {
		expiry = g.ExpiresAt
	}
	return tx.CreateToken(ctx, model.Token{Digest: id, Kind: model.KindAccess, GrantID: g.ID, Audience: g.Audience, Scopes: scopes, IssuedAt: now, ExpiresAt: expiry, RetainUntil: expiry})
}

// InspectAccessToken returns the effective permissions and the original
// grant ceiling from the same snapshot. A missing or inactive token has no ID.
func (l Ledger) InspectAccessToken(ctx context.Context, key string) (AccessToken, error) {
	var out AccessToken
	var parents []model.Grant
	err := l.Store.View(ctx, func(r store.Reader) error {
		var err error
		out, parents, err = l.resolveAccess(ctx, r, model.Digest(key), l.now())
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
func (l Ledger) resolveAccess(ctx context.Context, r store.Reader, id model.Digest, now time.Time) (AccessToken, []model.Grant, error) {
	tok, g, err := l.resolve(ctx, r, id, model.KindAccess, now)
	if err != nil || g.ID == "" {
		return AccessToken{}, nil, err
	}
	out := AccessToken{Grant: g, Scopes: tok.Scopes, Expires: tok.ExpiresAt}
	var parents []model.Grant
	actor := &out.Act
	// Previously issued exchanges without a parent retain their original TTL.
	for g.Parent != (model.ParentRef{}) {
		p := g.Parent
		if !g.ValidParent() {
			return AccessToken{}, nil, nil
		}
		t, owner, err := l.resolve(ctx, r, p.TokenHash, model.KindAccess, now)
		if err != nil || owner.ID != p.GrantID || owner.FamilyID != p.FamilyID || owner.Parent.Depth != p.Depth-1 ||
			owner.Subject != g.Subject || owner.SessionRef != g.SessionRef || tok.ExpiresAt.After(t.ExpiresAt) || !model.ScopeSubset(tok.Scopes, t.Scopes) {
			return AccessToken{}, nil, err
		}
		if p.ActorSubject != "" {
			*actor = &model.Actor{Subject: p.ActorSubject, ClientID: p.ActorClientID}
			actor = &(*actor).Act
		}
		if l.external() {
			parents = append(parents, owner)
		}
		tok, g = t, owner
	}
	return out, parents, nil
}

func (l Ledger) revoke(ctx context.Context, tx store.Tx, g model.Grant, now time.Time, kind, ref string) error {
	if g.Issuer != l.Issuer || !g.RevokedAt.IsZero() {
		return nil
	}
	if err := tx.RevokeGrant(ctx, model.GrantRevocation{GrantID: g.ID, At: now, Reason: kind}); err != nil {
		return err
	}
	return l.emit(ctx, tx, kind, ref, now)
}

func (l Ledger) RevokeGrant(ctx context.Context, ref string) error {
	if ref == "" {
		return model.ErrInvalid
	}
	return l.Store.Update(ctx, func(t store.Tx) error {
		g, err := t.Grant(ctx, model.GrantID(ref))
		if errors.Is(err, model.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		return l.revoke(ctx, t, g, l.now(), model.EventGrantRevoked, ref)
	})
}

func (l Ledger) RevokeToken(ctx context.Context, hash string, owns func(model.Grant) bool) error {
	if owns == nil {
		return model.ErrDenied
	}
	return l.Store.Update(ctx, func(t store.Tx) error {
		now := l.now()
		tok, err := t.Token(ctx, model.Digest(hash))
		if errors.Is(err, model.ErrNotFound) {
			return nil
		}
		if err != nil || tok.Kind != model.KindAccess || !tok.RevokedAt.IsZero() || !now.Before(tok.ExpiresAt) {
			return err
		}
		g, err := t.Grant(ctx, tok.GrantID)
		if errors.Is(err, model.ErrNotFound) {
			return nil
		}
		if err != nil || g.Issuer != l.Issuer || !g.RevokedAt.IsZero() || !owns(g) {
			return err
		}
		if err = t.RevokeToken(ctx, tok.Digest, now); err != nil {
			return err
		}
		return l.emit(ctx, t, model.EventTokenRevoked, hash, now)
	})
}
