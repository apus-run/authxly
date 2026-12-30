package authxly

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

// DefaultConsentTTL is used when Dependencies.Browser.Consents is enabled and ConsentTTL is unset.
const DefaultConsentTTL = 30 * 24 * time.Hour

// ConsentKey identifies one remembered consent scope set bound to a specific
// subject, client, client revision, and audience.
type ConsentKey struct {
	External                                    bool
	Subject, ClientID, ClientRevision, Audience string
}

// RememberedConsent records previously granted scopes and their expiration time.
type RememberedConsent struct {
	Scopes    []string
	ExpiresAt time.Time
}

// Covers reports whether rc is unexpired at now and covers every requested scope.
func (rc RememberedConsent) Covers(requested []string, now time.Time) bool {
	if len(requested) == 0 || len(rc.Scopes) == 0 {
		return false
	}
	if !rc.ExpiresAt.IsZero() && !now.Before(rc.ExpiresAt) {
		return false
	}
	for _, sc := range requested {
		if sc == "" || !slices.Contains(rc.Scopes, sc) {
			return false
		}
	}
	return true
}

// ConsentStore persists remembered user consents keyed by subject, client,
// client revision, and audience.
type ConsentStore interface {
	Find(context.Context, ConsentKey) (RememberedConsent, bool, error)
	Save(context.Context, ConsentKey, RememberedConsent) error
	Delete(context.Context, ConsentKey) error
}

type storedConsent struct {
	Key             ConsentKey
	SubjectRevision string
	Scopes          []string
	Expires         time.Time
}

func consentKeyDigest(k ConsentKey) string {
	raw, _ := json.Marshal([]string{k.Subject, k.ClientID, k.ClientRevision, k.Audience})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

type ledgerConsentStore struct {
	ledger Ledger
}

// ConsentStore returns a Store-backed ConsentStore sharing the same Ledger
// namespace, clock, subject/client revision checks, outbox, and expiry cleanup.
func (l Ledger) ConsentStore() ConsentStore {
	return ledgerConsentStore{ledger: l}
}

func (s ledgerConsentStore) Find(c context.Context, k ConsentKey) (RememberedConsent, bool, error) {
	if k.Subject == "" || k.ClientID == "" || k.ClientRevision == "" || k.Audience == "" {
		return RememberedConsent{}, false, nil
	}
	// ConsentKeyFor can be called on a different Ledger from the one
	// serving this store. A shared directory always requires local checks.
	if s.ledger.directory() == sharedStore {
		k.External = false
	}
	var out RememberedConsent
	var found bool
	e := s.ledger.Store.View(c, func(r Reader) error {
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
		if _, e := load(c, r, "subject/"+k.Subject, &sub); e != nil {
			return e
		}
		if sub.Disabled || sub.Revision != sc.SubjectRevision {
			return nil
		}
		if !k.External {
			var v ClientView
			cFound, e := load(c, r, "client/"+k.ClientID, &v)
			if e != nil {
				return e
			}
			if !cFound || v.Revision != k.ClientRevision || !v.Allows(GrantTypeAuthorizationCode, k.Audience, sc.Scopes) {
				return nil
			}
		}
		out = RememberedConsent{
			Scopes:    slices.Clone(sc.Scopes),
			ExpiresAt: sc.Expires,
		}
		found = true
		return nil
	})
	if e != nil {
		return RememberedConsent{}, false, e
	}
	return out, found, nil
}

func (s ledgerConsentStore) Save(c context.Context, k ConsentKey, rc RememberedConsent) error {
	if k.Subject == "" || k.ClientID == "" || k.ClientRevision == "" || k.Audience == "" || len(rc.Scopes) == 0 {
		return ErrDenied
	}
	if s.ledger.directory() == sharedStore {
		k.External = false
	}
	scopes := make([]string, 0, len(rc.Scopes))
	for _, sc := range rc.Scopes {
		if !validScope(sc) {
			return ErrDenied
		}
		if !slices.Contains(scopes, sc) {
			scopes = append(scopes, sc)
		}
	}
	return s.ledger.Store.Update(c, func(t Tx) error {
		now := s.ledger.now()
		exp := rc.ExpiresAt
		if exp.IsZero() {
			exp = now.Add(DefaultConsentTTL)
		}
		if !now.Before(exp) {
			return ErrDenied
		}
		var sub subjectState
		if _, e := load(c, t, "subject/"+k.Subject, &sub); e != nil {
			return e
		}
		if sub.Disabled {
			return ErrDenied
		}
		if !k.External {
			var v ClientView
			cFound, e := load(c, t, "client/"+k.ClientID, &v)
			if e != nil {
				return e
			}
			if !cFound || v.Revision != k.ClientRevision {
				return ErrConflict
			}
			if !v.Allows(GrantTypeAuthorizationCode, k.Audience, scopes) {
				return ErrDenied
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
		return s.ledger.emit(c, t, EventConsentSaved, h, now)
	})
}

func (s ledgerConsentStore) Delete(c context.Context, k ConsentKey) error {
	if k.Subject == "" || k.ClientID == "" || k.ClientRevision == "" || k.Audience == "" {
		return ErrDenied
	}
	return s.ledger.Store.Update(c, func(t Tx) error {
		h := consentKeyDigest(k)
		if _, e := t.State().Get(c, "c/"+h); errors.Is(e, ErrNotFound) {
			return nil
		} else if e != nil {
			return e
		}
		if e := t.StateTx().Delete(c, "c/"+h); e != nil {
			return e
		}
		return s.ledger.emit(c, t, EventConsentRevoked, h, s.ledger.now())
	})
}

// ConsentKeyFor resolves the current ConsentKey for (subject, clientID, audience)
// using the live subject and client state in the Ledger. Returns ok=false if the
// subject or client is disabled.
func (l Ledger) ConsentKeyFor(c context.Context, subject, clientID, audience string) (ConsentKey, bool, error) {
	if subject == "" || clientID == "" || audience == "" {
		return ConsentKey{}, false, nil
	}
	cl, err := l.externalClient(c, clientID)
	if IsDenied(err) {
		return ConsentKey{}, false, nil
	}
	if err != nil {
		return ConsentKey{}, false, err
	}
	var key ConsentKey
	var ok bool
	e := l.Store.View(c, func(r Reader) error {
		var sub subjectState
		if _, e := load(c, r, "subject/"+subject, &sub); e != nil {
			return e
		}
		if sub.Disabled {
			return nil
		}
		v, cFound, e := clientAt(c, r, clientID, cl)
		if e != nil {
			return e
		}
		if !cFound || !v.Enabled || !slices.Contains(v.Audiences, audience) || !slices.Contains(v.GrantTypes, GrantTypeAuthorizationCode) {
			return nil
		}
		key = ConsentKey{
			External:       cl.ID != "",
			Subject:        subject,
			ClientID:       clientID,
			ClientRevision: v.Revision,
			Audience:       audience,
		}
		ok = true
		return nil
	})
	if e != nil {
		return ConsentKey{}, false, e
	}
	return key, ok, nil
}

// ApproveSilent atomically issues an authorization code grant without a pending
// interactive consent record, used when a valid remembered consent already covers
// the requested scopes.
func (l Ledger) ApproveSilent(c context.Context, k, ref string, body []byte, a Access, redirect string) (bool, error) {
	return l.approveSilent(c, "", "", k, ref, body, a, redirect)
}

// ApproveSilentFromLogin atomically consumes a pending login interaction and
// issues an authorization code grant when a valid remembered consent already
// covers the requested scopes.
func (l Ledger) ApproveSilentFromLogin(c context.Context, loginID, browser, k, ref string, body []byte, a Access, redirect string) (bool, error) {
	if loginID == "" || browser == "" {
		return false, ErrDenied
	}
	return l.approveSilent(c, loginID, browser, k, ref, body, a, redirect)
}

func (l Ledger) approveSilent(c context.Context, loginID, browser, k, ref string, body []byte, a Access, redirect string) (bool, error) {
	if !validGrantInput(k, ref, a, redirect) {
		return false, ErrDenied
	}
	cl, err := l.externalClient(c, a.ClientID)
	if err != nil {
		return false, err
	}
	approved := false
	e := l.Store.Update(c, func(t Tx) error {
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
		b, ok, err := l.bind(c, t, ref, a, redirect, GrantTypeAuthorizationCode, cl)
		if err != nil || !ok {
			return err
		}
		if loginID != "" {
			if b.ClientRevision != loginRevision {
				return ErrDenied
			}
			if e := t.DeleteInteraction(c, InteractionID(loginID)); e != nil {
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
