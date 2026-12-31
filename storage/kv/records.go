package kv

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"
	"unicode/utf8"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/model"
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
	// Identifiers are also embedded in JSON. Reject bytes that JSON
	// would substitute with a different string on the next read.
	if !utf8.ValidString(key) {
		return ax.ErrInvalid
	}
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
	v, err := lookup[ax.Grant](c, r.raw, "grant/"+string(id))
	if err == nil && v.ID != id {
		return ax.Grant{}, ax.ErrConflict
	}
	return v, err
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

func (r records) Token(c context.Context, id model.Digest) (model.Token, error) {
	v, err := lookup[model.Token](c, r.raw, "token/"+string(id))
	if err == nil && v.Digest != id {
		return model.Token{}, ax.ErrConflict
	}
	return v, err
}

func (r records) Interaction(c context.Context, id ax.InteractionID) (model.Interaction, error) {
	v, err := lookup[model.Interaction](c, r.raw, "interaction/"+string(id))
	if err == nil && v.ID != id {
		return model.Interaction{}, ax.ErrConflict
	}
	return v, err
}

// Issuance checks a grant and code several times before committing.
// Keep backend reads bounded while detaching all mutable fields.
func (t *mutation) Grant(ctx context.Context, id ax.GrantID) (ax.Grant, error) {
	if err := t.check(ctx); err != nil {
		return ax.Grant{}, err
	}
	if t.grant == nil || t.grant.ID != id {
		g, err := t.records.Grant(ctx, id)
		if err != nil {
			return ax.Grant{}, err
		}
		t.grant = &g
	}
	g := *t.grant
	g.Scopes = slices.Clone(g.Scopes)
	return g, nil
}

func (t *mutation) Token(ctx context.Context, id model.Digest) (model.Token, error) {
	if err := t.check(ctx); err != nil {
		return model.Token{}, err
	}
	if t.token == nil || t.token.Digest != id {
		v, err := t.records.Token(ctx, id)
		if err != nil {
			return model.Token{}, err
		}
		t.token = &v
	}
	v := *t.token
	v.Scopes = slices.Clone(v.Scopes)
	v.Payload = slices.Clone(v.Payload)
	return v, nil
}

func (t *mutation) saveGrant(ctx context.Context, g ax.Grant) error {
	if err := put(ctx, t.tx, "grant/"+string(g.ID), g); err != nil {
		return err
	}
	t.grant = &g
	return nil
}

func (t *mutation) saveToken(ctx context.Context, v model.Token) error {
	if err := put(ctx, t.tx, "token/"+string(v.Digest), v); err != nil {
		return err
	}
	t.token = &v
	return nil
}

// The cached grant, owner indexes and JSON record must agree byte for byte.
func validGrantText(g ax.Grant) bool {
	p := g.Parent
	return validText(string(p.GrantID), string(p.FamilyID), string(p.TokenHash), string(p.ActorSubject), string(p.ActorClientID), string(g.ID), string(g.Subject), string(g.ClientID), string(g.SessionRef),
		string(g.GrantType), string(g.FamilyID), g.Issuer, g.Audience, g.RedirectURI,
		g.ClientRevision, g.SecurityEpoch, g.SubjectRevision, g.RevokeReason) && validText(g.Scopes...)
}

func validText(values ...string) bool {
	for _, s := range values {
		if !utf8.ValidString(s) {
			return false
		}
	}
	return true
}

func (t *mutation) CreateGrant(c context.Context, g ax.Grant) error {
	if !validGrantText(g) {
		return ax.ErrInvalid
	}
	if err := g.ValidateCreation(); err != nil {
		return err
	}
	if err := create(c, t.tx, "grant/"+string(g.ID), g); err != nil {
		return err
	}
	g.Scopes = slices.Clone(g.Scopes)
	t.grant = &g
	if err := t.indexGrant(c, g); err != nil {
		return err
	}
	return enqueue(c, t.tx, "grant", string(g.ID), g.Deadline())
}

func (t *mutation) ActivateGrant(c context.Context, v model.Activation) error {
	g, err := t.Grant(c, v.GrantID)
	if err != nil {
		return err
	}
	code, err := t.Token(c, model.Digest(g.ID))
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
	return t.saveGrant(c, g)
}

func (t *mutation) RevokeGrant(c context.Context, v model.GrantRevocation) error {
	if v.At.IsZero() || v.GrantID == "" || !utf8.ValidString(v.Reason) {
		return ax.ErrInvalid
	}
	g, err := t.Grant(c, v.GrantID)
	if err != nil || !g.RevokedAt.IsZero() {
		return err
	}
	g.RevokedAt, g.RevokeReason = v.At, v.Reason
	return t.saveGrant(c, g)
}

func (t *mutation) CreateToken(c context.Context, v model.Token) error {
	if !validText(string(v.Digest), string(v.GrantID), string(v.ClientID), v.ClientRevision, v.SecurityEpoch, v.Audience, v.Issuer) || !validText(v.Scopes...) {
		return ax.ErrInvalid
	}
	var g ax.Grant
	if v.Kind != model.KindService {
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
	if v.Kind == model.KindRefresh {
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

func (t *mutation) ConsumeToken(c context.Context, id model.Digest, at time.Time) error {
	v, err := t.Token(c, id)
	if err != nil {
		return err
	}
	if at.IsZero() || v.Kind != model.KindCode && v.Kind != model.KindRefresh {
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
	if v.Kind == model.KindRefresh {
		key := "current/" + string(g.ID)
		current, err := lookup[model.Digest](c, t.tx, key)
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
	return t.saveToken(c, v)
}

func (t *mutation) RevokeToken(c context.Context, id model.Digest, at time.Time) error {
	if at.IsZero() {
		return ax.ErrInvalid
	}
	v, err := t.Token(c, id)
	if err != nil || !v.RevokedAt.IsZero() {
		return err
	}
	v.RevokedAt = at
	return t.saveToken(c, v)
}

// PutInteraction creates a pending interaction or adds a one-use confirmation.
// An existing request is immutable.
func (t *mutation) PutInteraction(c context.Context, v model.Interaction) error {
	if err := v.Validate(); err != nil {
		return err
	}
	if v.Consent != nil && !validGrantText(v.Consent.Grant) {
		return ax.ErrInvalid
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

func (t *mutation) DeleteInteraction(c context.Context, id ax.InteractionID) error {
	return t.tx.Delete(c, "interaction/"+string(id))
}

func (t *mutation) AppendEvent(c context.Context, e ax.Event) error {
	return ax.AppendEvent(c, t, e)
}
