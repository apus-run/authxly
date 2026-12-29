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

// DefaultConsentTTL is used when Dependencies.Consents is enabled and ConsentTTL is unset.
const DefaultConsentTTL = 30 * 24 * time.Hour

// ConsentKey identifies one remembered consent scope set bound to a specific
// subject, client, client revision, and audience.
type ConsentKey struct {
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
	if k.Subject == "" || k.ClientID == "" || k.Audience == "" {
		return RememberedConsent{}, false, nil
	}
	var out RememberedConsent
	var found bool
	e := view(c, s.ledger.Store, func(get func(context.Context, string) ([]byte, error)) error {
		now := s.ledger.now()
		var sc storedConsent
		ok, e := load(c, get, "c/"+consentKeyDigest(k), &sc)
		if e != nil || !ok || !now.Before(sc.Expires) {
			return e
		}
		if sc.Key != k {
			return nil
		}
		var sub subjectState
		if _, e := load(c, get, "subject/"+k.Subject, &sub); e != nil {
			return e
		}
		if sub.Disabled || sub.Revision != sc.SubjectRevision {
			return nil
		}
		var v ClientView
		cFound, e := load(c, get, "client/"+k.ClientID, &v)
		if e != nil {
			return e
		}
		if cFound && (!v.Enabled || v.Revision != k.ClientRevision) {
			return nil
		}
		if !cFound && k.ClientRevision != "" {
			return nil
		}
		out = RememberedConsent{
			Scopes:    slices.Clone(sc.Scopes),
			ExpiresAt: sc.Expires,
		}
		found = true
		return nil
	})
	return out, found, e
}

func (s ledgerConsentStore) Save(c context.Context, k ConsentKey, rc RememberedConsent) error {
	if k.Subject == "" || k.ClientID == "" || k.Audience == "" || len(rc.Scopes) == 0 {
		return ErrDenied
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
	return Update(c, s.ledger.Store, func(t Tx) error {
		now := s.ledger.now()
		exp := rc.ExpiresAt
		if exp.IsZero() {
			exp = now.Add(DefaultConsentTTL)
		}
		if !now.Before(exp) {
			return ErrDenied
		}
		var sub subjectState
		if _, e := load(c, t.Get, "subject/"+k.Subject, &sub); e != nil {
			return e
		}
		if sub.Disabled {
			return ErrDenied
		}
		var v ClientView
		cFound, e := load(c, t.Get, "client/"+k.ClientID, &v)
		if e != nil {
			return e
		}
		if cFound {
			if !v.Enabled {
				return ErrDenied
			}
			if v.Revision != k.ClientRevision {
				return ErrConflict
			}
			if !slices.Contains(v.Audiences, k.Audience) {
				return ErrDenied
			}
			for _, sc := range scopes {
				if !slices.Contains(v.Scopes, sc) {
					return ErrDenied
				}
			}
		} else if k.ClientRevision != "" {
			return ErrConflict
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
	if k.Subject == "" || k.ClientID == "" || k.Audience == "" {
		return ErrDenied
	}
	return Update(c, s.ledger.Store, func(t Tx) error {
		h := consentKeyDigest(k)
		if _, e := t.Get(c, "c/"+h); errors.Is(e, ErrNotFound) {
			return nil
		} else if e != nil {
			return e
		}
		if e := t.Delete(c, "c/"+h); e != nil {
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
	var key ConsentKey
	var ok bool
	e := view(c, l.Store, func(get func(context.Context, string) ([]byte, error)) error {
		var sub subjectState
		if _, e := load(c, get, "subject/"+subject, &sub); e != nil {
			return e
		}
		if sub.Disabled {
			return nil
		}
		var v ClientView
		cFound, e := load(c, get, "client/"+clientID, &v)
		if e != nil {
			return e
		}
		if cFound && !v.Enabled {
			return nil
		}
		key = ConsentKey{
			Subject:        subject,
			ClientID:       clientID,
			ClientRevision: v.Revision,
			Audience:       audience,
		}
		ok = true
		return nil
	})
	return key, ok, e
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
	if k == "" || ref == "" || a.Subject == "" || a.ClientID == "" || a.Audience == "" || redirect == "" || len(a.Scopes) == 0 {
		return false, ErrDenied
	}
	approved := false
	e := Update(c, l.Store, func(t Tx) error {
		now := l.now()
		if loginID != "" {
			var st LoginState
			ok, e := load(c, t.Get, "l/"+loginID, &st)
			if e != nil {
				return e
			}
			if !ok || st.Browser != browser || st.ClientID != a.ClientID || !now.Before(st.At.Add(10*time.Minute)) {
				return nil
			}
		}
		var sub subjectState
		if _, e := load(c, t.Get, "subject/"+a.Subject, &sub); e != nil {
			return e
		}
		if sub.Disabled {
			return nil
		}
		var v ClientView
		found, e := load(c, t.Get, "client/"+a.ClientID, &v)
		if e != nil {
			return e
		}
		if found {
			matchedRedirect := false
			for _, reg := range v.RedirectURIs {
				if MatchRedirectURI(reg, redirect, v.Public) {
					matchedRedirect = true
					break
				}
			}
			if !v.Enabled || !matchedRedirect || !slices.Contains(v.Audiences, a.Audience) {
				return nil
			}
			for _, scope := range a.Scopes {
				if !slices.Contains(v.Scopes, scope) {
					return nil
				}
			}
		}
		if b, e := blocked(c, t.Get, ref); e != nil || b {
			return e
		}
		if loginID != "" {
			if e := t.Delete(c, "l/"+loginID); e != nil {
				return e
			}
		}
		b := binding{Subject: a.Subject, Client: a.ClientID, SubjectRevision: sub.Revision, ClientRevision: v.Revision}
		if e := create(c, t, "g/"+k, grant{Binding: b, Ref: ref, Payload: body, Expires: now.Add(time.Minute)}); e != nil {
			return e
		}
		if e := enqueue(c, t, "g", k, now.Add(661*time.Second)); e != nil {
			return e
		}
		if e := recordSessionParticipant(c, t, ref, a.Subject, a.ClientID); e != nil {
			return e
		}
		if e := create(c, t, "e/"+k+"/approved", true); e != nil {
			return e
		}
		if e := l.emit(c, t, EventGrantApproved, k, now); e != nil {
			return e
		}
		approved = true
		return nil
	})
	return approved && e == nil, e
}
