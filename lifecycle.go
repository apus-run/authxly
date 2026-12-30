package authxly

import (
	"slices"
	"time"
)

// Active reports whether the authorization is in its usable lifetime.
// Session, client and subject checks still apply.
func (g Grant) Active(now time.Time) bool {
	return !g.ActivatedAt.IsZero() && !now.Before(g.ActivatedAt) && g.RevokedAt.IsZero() && now.Before(g.ExpiresAt)
}

func (g Grant) validParent() bool {
	p := g.Parent
	return g.GrantType == GrantTypeTokenExchange && p.GrantID != "" && p.GrantID != g.ID && p.TokenHash != "" &&
		p.Depth > 0 && p.Depth <= maxExchangeDepth && (p.ActorSubject == "") == (p.ActorClientID == "")
}

// ValidateCreation checks the two valid starting states of a grant.
// A code waits for redemption. Direct issues start active.
func (g Grant) ValidateCreation() error {
	if g.GrantType == GrantTypeTokenExchange {
		if !g.validParent() {
			return ErrInvalid
		}
	} else if g.Parent != (ParentRef{}) {
		return ErrInvalid
	}
	if !g.Standalone && (g.Subject == "" || g.ClientID == "" || g.GrantType == "" || g.Audience == "" || !scopeSubset(g.Scopes, g.Scopes)) {
		return ErrInvalid
	}
	if g.ID == "" || g.CreatedAt.IsZero() || !g.Deadline().After(g.CreatedAt) || !g.RevokedAt.IsZero() || g.FamilyID != "" || g.RevokeReason != "" || g.Offline || g.OfflineSurvivesLogout {
		return ErrInvalid
	}
	if g.ExpiresAt.IsZero() {
		if !g.ActivatedAt.IsZero() {
			return ErrInvalid
		}
	} else if !g.RedeemBy.IsZero() || !g.ActivatedAt.Equal(g.CreatedAt) {
		return ErrInvalid
	}
	return nil
}

// Activate binds the consumed code to a single immutable grant deadline.
func (g *Grant) Activate(v Activation, code Token) error {
	if v.GrantID != g.ID {
		return ErrInvalid
	}
	if v.At.IsZero() || !v.ExpiresAt.After(v.At) || v.At.Before(g.CreatedAt) || !v.At.Before(g.RedeemBy) || v.OfflineSurvivesLogout && !v.Offline {
		return ErrInvalid
	}
	if !g.ActivatedAt.IsZero() || !g.RevokedAt.IsZero() {
		return ErrConflict
	}
	if code.Kind != KindCode || code.GrantID != g.ID || !code.UsedAt.Equal(v.At) || !code.RevokedAt.IsZero() {
		return ErrConflict
	}
	if v.FamilyID != "" && !g.Refresh || v.Offline && (v.FamilyID == "" || !slices.Contains(g.Scopes, "offline_access")) {
		return ErrDenied
	}
	g.FamilyID, g.Offline, g.OfflineSurvivesLogout = v.FamilyID, v.Offline, v.OfflineSurvivesLogout
	g.ActivatedAt, g.ExpiresAt = v.At, v.ExpiresAt
	return nil
}

// ValidateCreation checks the token and its owner. For a service credential
// pass a zero Grant. Its owner is the registered client.
func (v Token) ValidateCreation(g Grant) error {
	if v.Kind != KindCode && len(v.Payload) > 0 {
		return ErrInvalid
	}
	if v.Digest == "" || v.Kind < KindCode || v.Kind > KindService || v.IssuedAt.IsZero() || !v.ExpiresAt.After(v.IssuedAt) || v.RetainUntil.Before(v.ExpiresAt) || !v.UsedAt.IsZero() || !v.RevokedAt.IsZero() {
		return ErrInvalid
	}
	if v.Kind == KindService {
		if g.ID != "" || v.GrantID != "" || v.ClientID == "" || v.ClientRevision == "" || v.Audience == "" || len(v.Scopes) == 0 {
			return ErrInvalid
		}
		return nil
	}
	if g.ID == "" || g.ID != v.GrantID || v.ClientID != "" || v.ClientRevision != "" || v.SecurityEpoch != "" || v.External || v.Issuer != "" {
		return ErrInvalid
	}
	if v.Kind == KindCode {
		if v.Digest != Digest(g.ID) || !g.ActivatedAt.IsZero() || !v.ExpiresAt.Equal(g.RedeemBy) || !v.IssuedAt.Equal(g.CreatedAt) || len(v.Scopes) != len(g.Scopes) {
			return ErrDenied
		}
	} else if !g.Active(v.IssuedAt) {
		return ErrDenied
	}
	if v.Kind == KindRefresh && (g.FamilyID == "" || !g.Refresh || v.RetainUntil.Before(g.ExpiresAt) || len(v.Scopes) != len(g.Scopes)) {
		return ErrDenied
	}
	if !g.RevokedAt.IsZero() || v.ExpiresAt.After(g.Deadline()) || !g.Standalone && !g.Allows(v.Audience, v.Scopes) {
		return ErrDenied
	}
	return nil
}
