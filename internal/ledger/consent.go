package ledger

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/apus-run/authxly/model"
	"github.com/apus-run/authxly/store"
)

type storedConsent struct {
	Key             model.ConsentKey
	SubjectRevision string
	Scopes          []string
	Expires         time.Time
}

func consentKeyDigest(k model.ConsentKey) string {
	raw, _ := json.Marshal([]string{string(k.Subject), string(k.ClientID), k.ClientRevision, k.Audience})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

type ledgerConsentStore struct {
	ledger Ledger
}

// ConsentStore returns a Store-backed ConsentStore sharing the same Ledger
// namespace, clock, subject/client revision checks, outbox, and expiry cleanup.
func (l Ledger) ConsentStore() model.ConsentStore {
	return ledgerConsentStore{ledger: l}
}

func (s ledgerConsentStore) Find(c context.Context, k model.ConsentKey) (model.RememberedConsent, bool, error) {
	if k.Subject == "" || k.ClientID == "" || k.ClientRevision == "" || k.Audience == "" {
		return model.RememberedConsent{}, false, nil
	}
	// ConsentKeyFor can be called on a different Ledger from the one
	// serving this store. A shared directory always requires local checks.
	if s.ledger.directory() == sharedStore {
		k.External = false
	}
	var out model.RememberedConsent
	var found bool
	e := s.ledger.Store.View(c, func(r store.Reader) error {
		now := s.ledger.now()
		var sc storedConsent
		ok, e := load(c, r, "c/"+consentKeyDigest(k), &sc)
		if e != nil || !ok || !now.Before(sc.Expires) {
			return e
		}
		// Older observer-wrapped providers marked local records external.
		// A local lookup still validates the exact revision and scope below.
		if !k.External {
			sc.Key.External = false
		}
		if sc.Key != k {
			return nil
		}
		var sub subjectState
		if _, e := load(c, r, "subject/"+string(k.Subject), &sub); e != nil {
			return e
		}
		if sub.Disabled || sub.Revision != sc.SubjectRevision {
			return nil
		}
		if !k.External {
			var v model.Client
			cFound, e := load(c, r, "client/"+string(k.ClientID), &v)
			if e != nil {
				return e
			}
			if !cFound || v.Revision != k.ClientRevision || !v.Allows(model.GrantTypeAuthorizationCode, k.Audience, sc.Scopes) {
				return nil
			}
		}
		out = model.RememberedConsent{
			Scopes:    slices.Clone(sc.Scopes),
			ExpiresAt: sc.Expires,
		}
		found = true
		return nil
	})
	if e != nil {
		return model.RememberedConsent{}, false, e
	}
	return out, found, nil
}

func (s ledgerConsentStore) Save(c context.Context, k model.ConsentKey, rc model.RememberedConsent) error {
	if k.Subject == "" || k.ClientID == "" || k.ClientRevision == "" || k.Audience == "" || len(rc.Scopes) == 0 {
		return model.ErrDenied
	}
	if s.ledger.directory() == sharedStore {
		k.External = false
	}
	scopes := make([]string, 0, len(rc.Scopes))
	for _, sc := range rc.Scopes {
		if !model.ValidScope(sc) {
			return model.ErrDenied
		}
		if !slices.Contains(scopes, sc) {
			scopes = append(scopes, sc)
		}
	}
	return s.ledger.Store.Update(c, func(t store.Tx) error {
		now := s.ledger.now()
		exp := rc.ExpiresAt
		if exp.IsZero() {
			exp = now.Add(model.DefaultConsentTTL)
		}
		if !now.Before(exp) {
			return model.ErrDenied
		}
		var sub subjectState
		if _, e := load(c, t, "subject/"+string(k.Subject), &sub); e != nil {
			return e
		}
		if sub.Disabled {
			return model.ErrDenied
		}
		if !k.External {
			var v model.Client
			cFound, e := load(c, t, "client/"+string(k.ClientID), &v)
			if e != nil {
				return e
			}
			if !cFound || v.Revision != k.ClientRevision {
				return model.ErrConflict
			}
			if !v.Allows(model.GrantTypeAuthorizationCode, k.Audience, scopes) {
				return model.ErrDenied
			}
		}
		h := consentKeyDigest(k)
		rec := storedConsent{
			Key:             k,
			SubjectRevision: sub.Revision,
			Scopes:          scopes,
			Expires:         exp,
		}
		if e := put(c, t, "c/"+h, rec); e != nil {
			return e
		}
		if e := enqueue(c, t, "c", h, exp); e != nil {
			return e
		}
		return s.ledger.emit(c, t, model.EventConsentSaved, h, now)
	})
}

func (s ledgerConsentStore) Delete(c context.Context, k model.ConsentKey) error {
	if k.Subject == "" || k.ClientID == "" || k.ClientRevision == "" || k.Audience == "" {
		return model.ErrDenied
	}
	return s.ledger.Store.Update(c, func(t store.Tx) error {
		h := consentKeyDigest(k)
		if _, e := t.State().Get(c, "c/"+h); errors.Is(e, model.ErrNotFound) {
			return nil
		} else if e != nil {
			return e
		}
		if e := t.StateTx().Delete(c, "c/"+h); e != nil {
			return e
		}
		return s.ledger.emit(c, t, model.EventConsentRevoked, h, s.ledger.now())
	})
}

// ConsentKeyFor resolves the current ConsentKey for (subject, clientID, audience)
// using the live subject and client state in the Ledger. Returns ok=false if the
// subject or client is disabled.
func (l Ledger) ConsentKeyFor(c context.Context, subject, clientID, audience string) (model.ConsentKey, bool, error) {
	if subject == "" || clientID == "" || audience == "" {
		return model.ConsentKey{}, false, nil
	}
	cl, err := l.externalClient(c, model.ClientID(clientID))
	if model.IsDenied(err) {
		return model.ConsentKey{}, false, nil
	}
	if err != nil {
		return model.ConsentKey{}, false, err
	}
	var key model.ConsentKey
	var ok bool
	e := l.Store.View(c, func(r store.Reader) error {
		var sub subjectState
		if _, e := load(c, r, "subject/"+subject, &sub); e != nil {
			return e
		}
		if sub.Disabled {
			return nil
		}
		v, cFound, e := clientAt(c, r, model.ClientID(clientID), cl)
		if e != nil {
			return e
		}
		if !cFound || !v.Enabled || !slices.Contains(v.Audiences, audience) || !slices.Contains(v.GrantTypes, model.GrantTypeAuthorizationCode) {
			return nil
		}
		key = model.ConsentKey{
			External:       cl.ID != "",
			Subject:        model.SubjectID(subject),
			ClientID:       model.ClientID(clientID),
			ClientRevision: v.Revision,
			Audience:       audience,
		}
		ok = true
		return nil
	})
	if e != nil {
		return model.ConsentKey{}, false, e
	}
	return key, ok, nil
}

// ApproveSilent atomically issues an authorization code grant without a pending
// interactive consent record, used when a valid remembered consent already covers
// the requested scopes.
func (l Ledger) ApproveSilent(c context.Context, k, ref string, body []byte, a model.Access, redirect string) (bool, error) {
	return l.approveSilent(c, "", "", k, ref, body, a, redirect)
}

// ApproveSilentFromLogin atomically consumes a pending login interaction and
// issues an authorization code grant when a valid remembered consent already
// covers the requested scopes.
func (l Ledger) ApproveSilentFromLogin(c context.Context, loginID, browser, k, ref string, body []byte, a model.Access, redirect string) (bool, error) {
	if loginID == "" || browser == "" {
		return false, model.ErrDenied
	}
	return l.approveSilent(c, loginID, browser, k, ref, body, a, redirect)
}

func (l Ledger) approveSilent(c context.Context, loginID, browser, k, ref string, body []byte, a model.Access, redirect string) (bool, error) {
	if !validGrantInput(k, ref, a, redirect) {
		return false, model.ErrDenied
	}
	cl, err := l.externalClient(c, a.ClientID)
	if err != nil {
		return false, err
	}
	approved := false
	e := l.Store.Update(c, func(t store.Tx) error {
		approved = false
		now := l.now()
		var loginRevision string
		if loginID != "" {
			st, ok, err := loadLogin(c, t, loginID, browser, now)
			loginRevision = st.ClientRevision
			if err != nil || !ok || st.ClientID != a.ClientID {
				return err
			}
		}
		b, ok, err := l.bind(c, t, ref, a, redirect, model.GrantTypeAuthorizationCode, cl)
		if err != nil || !ok {
			return err
		}
		if loginID != "" {
			if b.ClientRevision != loginRevision {
				return model.ErrDenied
			}
			if e := t.DeleteInteraction(c, model.InteractionID(loginID)); e != nil {
				return e
			}
		}
		if err := l.createGrant(c, t, k, ref, body, b, now); err != nil {
			return err
		}
		approved = true
		return nil
	})
	return approved && e == nil, e
}
