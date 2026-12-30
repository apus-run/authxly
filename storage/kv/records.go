package kv

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	ax "github.com/apus-run/authxly"
)

func lookup[T any](c context.Context, r Reader, key string) (T, error) {
	var v T
	ok, err := load(c, r, key, &v)
	if err == nil && !ok {
		err = ax.ErrNotFound
	}
	return v, err
}

func load(c context.Context, r Reader, key string, out any) (bool, error) {
	data, err := r.Get(c, key)
	if errors.Is(err, ax.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return false, err
	}
	return true, nil
}

func put(c context.Context, t Tx, key string, v any) error {
	data, e := json.Marshal(v)
	if e != nil {
		return e
	}
	return t.Set(c, key, data)
}

func create(c context.Context, t Tx, key string, v any) error {
	_, err := t.Get(c, key)
	if err == nil {
		return ax.ErrDuplicate
	}
	if !errors.Is(err, ax.ErrNotFound) {
		return err
	}
	return put(c, t, key, v)
}

func (r records) Grant(c context.Context, id ax.GrantID) (ax.Grant, error) {
	return lookup[ax.Grant](c, r.raw, "grant/"+string(id))
}

func (r records) GrantByFamily(c context.Context, id ax.FamilyID) (ax.Grant, error) {
	key, err := lookup[ax.GrantID](c, r.raw, "family/"+string(id))
	if err != nil {
		return ax.Grant{}, err
	}
	g, err := r.Grant(c, key)
	if err == nil && g.FamilyID != id {
		return ax.Grant{}, ax.ErrConflict
	}
	return g, err
}

func (r records) Token(c context.Context, id ax.Digest) (ax.Token, error) {
	return lookup[ax.Token](c, r.raw, "token/"+string(id))
}

func (r records) Interaction(c context.Context, id ax.InteractionID) (ax.Interaction, error) {
	return lookup[ax.Interaction](c, r.raw, "interaction/"+string(id))
}

func (t mutation) CreateGrant(c context.Context, g ax.Grant) error {
	if err := g.ValidateCreation(); err != nil {
		return err
	}
	if err := create(c, t.tx, "grant/"+string(g.ID), g); err != nil {
		return err
	}
	if err := t.indexGrant(c, g); err != nil {
		return err
	}
	return enqueue(c, t.tx, "grant", string(g.ID), g.Deadline())
}

func (t mutation) ActivateGrant(c context.Context, v ax.Activation) error {
	g, err := t.Grant(c, v.GrantID)
	if err != nil {
		return err
	}
	code, err := t.Token(c, ax.Digest(g.ID))
	if err != nil {
		return err
	}
	if err := g.Activate(v, code); err != nil {
		return err
	}
	if v.FamilyID != "" {
		if err := create(c, t.tx, "family/"+string(v.FamilyID), g.ID); err != nil {
			return err
		}
	}
	if err := enqueue(c, t.tx, "grant", string(g.ID), g.ExpiresAt); err != nil {
		return err
	}
	return put(c, t.tx, "grant/"+string(g.ID), g)
}

func (t mutation) RevokeGrant(c context.Context, v ax.GrantRevocation) error {
	if v.At.IsZero() || v.GrantID == "" {
		return ax.ErrInvalid
	}
	g, err := t.Grant(c, v.GrantID)
	if err != nil || !g.RevokedAt.IsZero() {
		return err
	}
	g.RevokedAt, g.RevokeReason = v.At, v.Reason
	return put(c, t.tx, "grant/"+string(g.ID), g)
}

func (t mutation) CreateToken(c context.Context, v ax.Token) error {
	var g ax.Grant
	if v.Kind != ax.KindService {
		if v.GrantID == "" {
			return ax.ErrInvalid
		}
		var err error
		g, err = t.Grant(c, v.GrantID)
		if err != nil {
			return err
		}
	}
	if err := v.ValidateCreation(g); err != nil {
		return err
	}
	if v.Kind == ax.KindRefresh {
		err := create(c, t.tx, "current/"+string(g.ID), v.Digest)
		if errors.Is(err, ax.ErrDuplicate) {
			return ax.ErrConflict
		}
		if err != nil {
			return err
		}
	}
	if err := create(c, t.tx, "token/"+string(v.Digest), v); err != nil {
		return err
	}
	return enqueue(c, t.tx, "token", string(v.Digest), v.RetainUntil)
}

func (t mutation) ConsumeToken(c context.Context, id ax.Digest, at time.Time) error {
	v, err := t.Token(c, id)
	if err != nil {
		return err
	}
	if at.IsZero() || v.Kind != ax.KindCode && v.Kind != ax.KindRefresh {
		return ax.ErrInvalid
	}
	if !v.UsedAt.IsZero() || !v.RevokedAt.IsZero() || !at.Before(v.ExpiresAt) {
		return ax.ErrConflict
	}
	g, err := t.Grant(c, v.GrantID)
	if err != nil {
		return err
	}
	if at.Before(v.IssuedAt) || !g.RevokedAt.IsZero() || !at.Before(g.Deadline()) {
		return ax.ErrConflict
	}
	if v.Kind == ax.KindRefresh {
		key := "current/" + string(g.ID)
		current, err := lookup[ax.Digest](c, t.tx, key)
		if err != nil {
			return err
		}
		if current != id {
			return ax.ErrConflict
		}
		if err := t.tx.Delete(c, key); err != nil {
			return err
		}
	}
	v.UsedAt = at
	return put(c, t.tx, "token/"+string(id), v)
}

func (t mutation) RevokeToken(c context.Context, id ax.Digest, at time.Time) error {
	if at.IsZero() {
		return ax.ErrInvalid
	}
	v, err := t.Token(c, id)
	if err != nil || !v.RevokedAt.IsZero() {
		return err
	}
	v.RevokedAt = at
	return put(c, t.tx, "token/"+string(id), v)
}

// PutInteraction creates a pending interaction or adds a one-use confirmation.
// An existing request is immutable.
func (t mutation) PutInteraction(c context.Context, v ax.Interaction) error {
	if err := v.Validate(); err != nil {
		return err
	}
	key := "interaction/" + string(v.ID)
	if v.Consent != nil && v.Consent.Confirmation != nil {
		prev, err := t.Interaction(c, v.ID)
		if err != nil {
			return err
		}
		if prev.Consent == nil || prev.Consent.Confirmation != nil || !v.CreatedAt.Equal(prev.CreatedAt) {
			return ax.ErrConflict
		}
		if v.Consent.Confirmation.SessionRef != prev.Consent.Grant.SessionRef || !prev.Consent.Grant.Standalone && !v.Consent.Confirmation.Decision.ValidFor(prev.Consent.Grant.Scopes) {
			return ax.ErrDenied
		}
		prev.Consent.Confirmation = v.Consent.Confirmation
		return put(c, t.tx, key, prev)
	}
	if err := create(c, t.tx, key, v); err != nil {
		return err
	}
	return enqueue(c, t.tx, "interaction", string(v.ID), v.ExpiresAt)
}

func (t mutation) DeleteInteraction(c context.Context, id ax.InteractionID) error {
	return t.tx.Delete(c, "interaction/"+string(id))
}

func (t mutation) AppendEvent(c context.Context, e ax.Event) error {
	return ax.AppendEvent(c, t, e)
}
