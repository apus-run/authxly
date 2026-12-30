package authxly

import (
	"context"
	"crypto/rand"
	"errors"
	"net/url"
	"slices"
	"time"
)

// Ledger combines transactional CRUD into protocol transitions.
// Assign a dedicated Store namespace to each issuer.
type Ledger struct {
	Registry ClientRegistry
	Store    Store
	Issuer   string
	Now      func() time.Time
}

func (l Ledger) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

type subjectState struct {
	Disabled bool
	Revision string
}

func (l Ledger) bindingCurrent(c context.Context, r Reader, b Grant) (bool, error) {
	if ok, err := l.registered(c, r, b); err != nil || !ok || b.Standalone {
		return ok, err
	}
	if b.Subject == "" || b.ClientID == "" || b.GrantType == "" || b.Audience == "" || len(b.Scopes) == 0 {
		return false, nil
	}
	var sub subjectState
	if _, err := load(c, r, "subject/"+string(b.Subject), &sub); err != nil || sub.Disabled || sub.Revision != b.SubjectRevision {
		return false, err
	}
	return true, nil
}

func blocked(c context.Context, r Reader, ref string) (bool, error) {
	_, e := r.State().Get(c, "f/"+ref)
	if e == nil {
		return true, nil
	}
	if !errors.Is(e, ErrNotFound) {
		return true, e
	}
	return archived(c, r, "f", ref, nil)
}

func validGrantInput(id, ref string, a Access, redirect string) bool {
	return id != "" && ref != "" && redirect != "" && a.Subject != "" && a.ClientID != "" && a.Audience != "" && len(a.Scopes) > 0
}

func (l Ledger) Begin(c context.Context, id, ref, proof, q string, at time.Time) error {
	if id == "" || ref == "" || l.Registry != nil {
		return ErrDenied
	}
	return l.Store.Update(c, func(t Tx) error {
		return l.startConsent(c, t, id, Interaction{Consent: &ConsentState{Grant: Grant{Standalone: true, SessionRef: SessionRef(ref), Issuer: l.Issuer}, Proof: proof, Query: q}, CreatedAt: at})
	})
}

// BeginAccess rejects ended sessions and captures both revisions in the
// same transaction as the pending consent and EventInteractionStarted.
func (l Ledger) BeginAccess(c context.Context, id, ref, proof, q string, at time.Time, a Access, redirect string) error {
	if !validGrantInput(id, ref, a, redirect) {
		return ErrDenied
	}
	cl, err := l.externalClient(c, a.ClientID)
	if err != nil {
		return err
	}
	return l.Store.Update(c, func(t Tx) error {
		p := Interaction{Consent: &ConsentState{Grant: Grant{SessionRef: SessionRef(ref)}, Proof: proof, Query: q}, CreatedAt: at}
		return l.beginAccess(c, t, id, p, a, redirect, cl)
	})
}

func (l Ledger) beginAccess(c context.Context, t Tx, id string, p Interaction, a Access, redirect string, cl Client) error {
	b, ok, err := l.bind(c, t, string(p.Consent.Grant.SessionRef), a, redirect, GrantTypeAuthorizationCode, cl)
	if err != nil {
		return err
	}
	if !ok {
		return ErrDenied
	}
	p.Consent.Grant = b
	return l.startConsent(c, t, id, p)
}

func (l Ledger) startConsent(c context.Context, t Tx, id string, p Interaction) error {
	p.ID = InteractionID(id)
	p.ExpiresAt = p.CreatedAt.Add(InteractionTTL)
	if err := t.PutInteraction(c, p); err != nil {
		return err
	}
	return l.emit(c, t, EventInteractionStarted, id, p.CreatedAt)
}

func (l Ledger) pendingCurrent(c context.Context, r Reader, p Interaction, ref string, now time.Time) (bool, error) {
	if string(p.Consent.Grant.SessionRef) != ref || !now.Before(p.ExpiresAt) {
		return false, nil
	}
	if valid, err := l.bindingCurrent(c, r, p.Consent.Grant); err != nil || !valid {
		return false, err
	}
	ended, err := blocked(c, r, string(p.Consent.Grant.SessionRef))
	return !ended && err == nil, err
}

func (l Ledger) Pending(c context.Context, id, ref, proof string) (string, time.Time, error) {
	var q string
	var auth Grant
	var at time.Time
	e := l.Store.View(c, func(r Reader) error {
		var p Interaction
		ok, e := readPending(c, r, id, &p)
		if e != nil || !ok || p.Consent.Proof != proof {
			return e
		}
		if valid, e := l.pendingCurrent(c, r, p, ref, l.now()); e != nil || !valid {
			return e
		}
		q, at = p.Consent.Query, p.CreatedAt
		auth = p.Consent.Grant
		return nil
	})
	if e != nil {
		return "", time.Time{}, e
	}
	if q != "" {
		if ok, err := l.externalGrantCurrent(c, auth); !ok {
			return "", time.Time{}, err
		}
	}
	return q, at, nil
}

func (l Ledger) pendingClientCurrent(c context.Context, id string) (bool, error) {
	if !l.external() {
		return true, nil
	}
	var p Interaction
	err := l.Store.View(c, func(r Reader) error {
		_, err := readPending(c, r, id, &p)
		return err
	})
	if err != nil || p.Consent == nil || p.Consent.Grant.ClientID == "" {
		return false, err
	}
	return l.externalGrantCurrent(c, p.Consent.Grant)
}

func (l Ledger) Approve(c context.Context, k, ref string, body []byte, id string) (bool, error) {
	return l.approve(c, k, ref, body, id, nil)
}

// ApproveScopes issues a grant for an explicit subset of the pending consent.
// An OpenID request must remain an OpenID request.
func (l Ledger) ApproveScopes(c context.Context, k, ref string, body []byte, id string, scopes []string) (bool, error) {
	if len(scopes) == 0 {
		return false, ErrDenied
	}
	return l.approve(c, k, ref, body, id, scopes)
}

func (l Ledger) approve(c context.Context, k, ref string, body []byte, id string, scopes []string) (bool, error) {
	if k == "" {
		return false, ErrDenied
	}
	if valid, err := l.pendingClientCurrent(c, id); !valid {
		return false, err
	}
	approved := false
	e := l.Store.Update(c, func(t Tx) error {
		approved = false
		now := l.now()
		var p Interaction
		ok, e := readPending(c, t, id, &p)
		if e != nil || !ok {
			return e
		}
		if valid, e := l.pendingCurrent(c, t, p, ref, now); e != nil || !valid {
			return e
		}
		if scopes != nil {
			if !validSelection(scopes, p.Consent.Grant.Scopes) {
				return ErrDenied
			}
			p.Consent.Grant.Scopes = slices.Clone(scopes)
		}
		if e = t.DeleteInteraction(c, InteractionID(id)); e != nil {
			return e
		}
		if err := l.createGrant(c, t, k, ref, body, p.Consent.Grant, now); err != nil {
			return err
		}
		approved = true
		return nil
	})
	return approved && e == nil, e
}

func readPending(ctx context.Context, r Reader, id string, p *Interaction) (bool, error) {
	v, err := r.Interaction(ctx, InteractionID(id))
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	*p = v
	return err == nil && v.Consent != nil, err
}

func (l Ledger) createGrant(c context.Context, t Tx, k, ref string, body []byte, g Grant, now time.Time) error {
	g.ID = GrantID(k)
	g.CreatedAt = now
	// Until activation, the only live credential is the one-minute code.
	g.RedeemBy = now.Add(time.Minute)
	if err := t.CreateGrant(c, g); err != nil {
		return err
	}
	if err := t.CreateToken(c, Token{Digest: Digest(k), Kind: KindCode, GrantID: g.ID, Audience: g.Audience, Scopes: g.Scopes, IssuedAt: now, ExpiresAt: g.RedeemBy, RetainUntil: now.Add(661 * time.Second), Payload: body}); err != nil {
		return err
	}
	if !g.Standalone && g.ClientID != "" {
		if err := recordSessionParticipant(c, t, g, g.RedeemBy); err != nil {
			return err
		}
	}
	return l.emit(c, t, EventGrantApproved, k, now)
}

// Deny consumes a pending interaction once. Only use a validated registered redirect.
func (l Ledger) Deny(c context.Context, id, ref, proof, redirect, state string) (string, error) {
	if !ValidRedirectURI(redirect, true) {
		return "", ErrDenied
	}
	if ok, err := l.pendingClientCurrent(c, id); err != nil {
		return "", err
	} else if !ok {
		return "", ErrDenied
	}
	u, e := url.Parse(redirect)
	if e != nil {
		return "", ErrDenied
	}
	q := u.Query()
	q.Del("code")
	q.Set("error", "access_denied")
	q.Set("state", state)
	u.RawQuery = q.Encode()
	e = l.Store.Update(c, func(t Tx) error {
		var p Interaction
		ok, e := readPending(c, t, id, &p)
		if e != nil {
			return e
		}
		now := l.now()
		if !ok || p.Consent.Proof != proof || !p.Consent.Grant.Standalone && redirect != p.Consent.Grant.RedirectURI {
			return ErrDenied
		}
		valid, err := l.pendingCurrent(c, t, p, ref, now)
		if err != nil {
			return err
		}
		if !valid {
			return ErrDenied
		}
		if p.Consent.Confirmation != nil {
			return ErrDenied
		}
		if e = t.DeleteInteraction(c, InteractionID(id)); e != nil {
			return e
		}
		return l.emit(c, t, EventGrantDenied, id, now)
	})
	if e != nil {
		return "", e
	}
	return u.String(), nil
}

func (l Ledger) RevokeSession(c context.Context, ref string) error {
	if ref == "" {
		return ErrDenied
	}
	return l.Store.Update(c, func(t Tx) error {
		if b, e := blocked(c, t, ref); b || e != nil {
			return e
		}
		return l.startLogout(c, t, ref, "", l.now())
	})
}

func (l Ledger) LookupClient(c context.Context, id string) (ClientView, bool, error) {
	if id == "" {
		return ClientView{}, false, nil
	}
	var v ClientView
	var found bool
	err := l.Store.View(c, func(r Reader) error {
		var err error
		v, found, err = clientAt(c, r, id, Client{})
		return err
	})
	if err != nil {
		return Client{}, false, err
	}
	return v, found, nil
}

// SaveClient creates with an empty revision or replaces the exact revision read.
// Compatible edits preserve grants. The caller cannot choose the epoch.
// A confidential client without browser or logout routes may omit RedirectURIs.
// Such a client cannot start an authorization code flow.
func (l Ledger) SaveClient(c context.Context, v ClientView) (ClientView, error) {
	if !v.valid() {
		return Client{}, ErrDenied
	}
	expected := v.Revision
	v = v.clone()
	v.Revision = rand.Text()
	e := l.Store.Update(c, func(t Tx) error {
		var old ClientView
		found, e := load(c, t, "client/"+v.ID, &old)
		if e != nil {
			return e
		}
		if found != (expected != "") || old.Revision != expected {
			return ErrConflict
		}
		v.SecurityEpoch = old.epoch()
		if !found || old.Enabled && !v.Enabled || old.Public != v.Public {
			v.SecurityEpoch = rand.Text()
		}
		if e := put(c, t, "client/"+v.ID, v); e != nil {
			return e
		}
		if !v.Enabled {
			return l.emit(c, t, EventClientDisabled, v.ID, l.now())
		}
		return nil
	})
	if e != nil {
		return ClientView{}, e
	}
	return v, nil
}

func (l Ledger) SetSubjectEnabled(c context.Context, sub string, enabled bool) error {
	return l.subject(c, sub, &enabled)
}

func (l Ledger) RevokeSubject(c context.Context, sub string) error { return l.subject(c, sub, nil) }

func (l Ledger) subject(c context.Context, sub string, enabled *bool) error {
	if sub == "" {
		return ErrDenied
	}
	return l.Store.Update(c, func(t Tx) error {
		var s subjectState
		if _, e := load(c, t, "subject/"+sub, &s); e != nil {
			return e
		}
		if enabled != nil {
			if s.Disabled == !*enabled {
				return nil
			}
			s.Disabled = !*enabled
		}
		s.Revision = rand.Text()
		return put(c, t, "subject/"+sub, s)
	})
}

// Cleanup delegates retention to the selected storage driver.
func (l Ledger) Cleanup(ctx context.Context, limit int) (int, error) {
	return l.Store.DeleteExpired(ctx, l.now(), limit)
}
