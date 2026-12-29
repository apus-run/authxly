package authxly

import (
	"context"
	"errors"
	"slices"
	"time"
)

// LoginState holds a short-lived pending login or reauthentication interaction.
type LoginState struct {
	ClientID, Query, Browser string
	Force                    bool
	MaxAge                   *time.Duration
	At                       time.Time
}

// LogoutState holds a short-lived logout confirmation record bound to one browser and session.
type LogoutState struct {
	SessionRef, Subject, Browser, Proof string
	ClientID, RedirectURI, State        string
	At                                  time.Time
}

type logoutPending struct {
	SessionRef string
	At         time.Time
}

// BeginLogin records a one-shot login or reauthentication interaction bound to a browser cookie digest.
func (l Ledger) BeginLogin(c context.Context, id, browser, clientID, query string, force bool, maxAge *time.Duration, at time.Time) error {
	if id == "" || browser == "" || clientID == "" || query == "" {
		return ErrDenied
	}
	var maxCopy *time.Duration
	if maxAge != nil {
		d := *maxAge
		maxCopy = &d
	}
	return Update(c, l.Store, func(t Tx) error {
		if e := enqueue(c, t, "l", id, at.Add(10*time.Minute)); e != nil {
			return e
		}
		return create(c, t, "l/"+id, LoginState{
			ClientID: clientID,
			Query:    query,
			Browser:  browser,
			Force:    force,
			MaxAge:   maxCopy,
			At:       at,
		})
	})
}

// PeekLogin reads an active login interaction matching the browser binding digest.
func (l Ledger) PeekLogin(c context.Context, id, browser string) (LoginState, bool, error) {
	if id == "" || browser == "" {
		return LoginState{}, false, nil
	}
	var out LoginState
	var found bool
	e := view(c, l.Store, func(get func(context.Context, string) ([]byte, error)) error {
		var st LoginState
		ok, e := load(c, get, "l/"+id, &st)
		if e != nil || !ok || st.Browser != browser || !l.now().Before(st.At.Add(10*time.Minute)) {
			return e
		}
		out = st
		found = true
		return nil
	})
	return out, found, e
}

// CompleteLogin atomically consumes a login interaction and transitions it into a pending consent.
func (l Ledger) CompleteLogin(c context.Context, loginID, browser, consentID, ref, proof, q string, at time.Time, a Access, redirect string) error {
	if loginID == "" || browser == "" || consentID == "" || ref == "" || a.Subject == "" || a.ClientID == "" || redirect == "" || a.Audience == "" || len(a.Scopes) == 0 {
		return ErrDenied
	}
	return Update(c, l.Store, func(t Tx) error {
		var st LoginState
		ok, e := load(c, t.Get, "l/"+loginID, &st)
		if e != nil {
			return e
		}
		if !ok || st.Browser != browser || st.ClientID != a.ClientID || !l.now().Before(st.At.Add(10*time.Minute)) {
			return ErrDenied
		}
		var sub subjectState
		var v ClientView
		if _, e := load(c, t.Get, "subject/"+a.Subject, &sub); e != nil {
			return e
		}
		if sub.Disabled {
			return ErrDenied
		}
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
				return ErrDenied
			}
			for _, scope := range a.Scopes {
				if !slices.Contains(v.Scopes, scope) {
					return ErrDenied
				}
			}
		}
		if e := t.Delete(c, "l/"+loginID); e != nil {
			return e
		}
		b := binding{Subject: a.Subject, Client: a.ClientID, SubjectRevision: sub.Revision, ClientRevision: v.Revision}
		if e := enqueue(c, t, "p", consentID, at.Add(10*time.Minute)); e != nil {
			return e
		}
		return create(c, t, "p/"+consentID, pending{b, ref, proof, q, at})
	})
}

// BeginLogoutConfirm stores a one-shot logout confirmation bound to browser, session and CSRF proof.
func (l Ledger) BeginLogoutConfirm(c context.Context, id, ref, sub, browser, proof, clientID, redirectURI, state string, at time.Time) error {
	if id == "" || ref == "" || sub == "" || browser == "" || proof == "" {
		return ErrDenied
	}
	return Update(c, l.Store, func(t Tx) error {
		if e := enqueue(c, t, "lc", id, at.Add(10*time.Minute)); e != nil {
			return e
		}
		return create(c, t, "lc/"+id, LogoutState{
			SessionRef:  ref,
			Subject:     sub,
			Browser:     browser,
			Proof:       proof,
			ClientID:    clientID,
			RedirectURI: redirectURI,
			State:       state,
			At:          at,
		})
	})
}

// CancelLogout consumes a logout confirmation without revoking any grants or sessions.
func (l Ledger) CancelLogout(c context.Context, id, ref, browser, proof string) error {
	if id == "" || ref == "" || browser == "" || proof == "" {
		return ErrDenied
	}
	return Update(c, l.Store, func(t Tx) error {
		var st LogoutState
		ok, e := load(c, t.Get, "lc/"+id, &st)
		if e != nil {
			return e
		}
		if !ok || st.SessionRef != ref || st.Browser != browser || st.Proof != proof || !l.now().Before(st.At.Add(10*time.Minute)) {
			return ErrDenied
		}
		return t.Delete(c, "lc/"+id)
	})
}

// ConfirmLogout atomically consumes the logout confirmation, sets the session
// revocation barrier (f/<ref>), and records logout_pending/<ref> until the host
// finishes terminating the exact session.
func (l Ledger) ConfirmLogout(c context.Context, id, ref, browser, proof string, at time.Time) (LogoutState, error) {
	if id == "" || ref == "" || browser == "" || proof == "" {
		return LogoutState{}, ErrDenied
	}
	var out LogoutState
	e := Update(c, l.Store, func(t Tx) error {
		var st LogoutState
		ok, e := load(c, t.Get, "lc/"+id, &st)
		if e != nil {
			return e
		}
		if !ok || st.SessionRef != ref || st.Browser != browser || st.Proof != proof || !l.now().Before(st.At.Add(10*time.Minute)) {
			return ErrDenied
		}
		if e := t.Delete(c, "lc/"+id); e != nil {
			return e
		}
		if e := put(c, t, "f/"+ref, true); e != nil {
			return e
		}
		if e := put(c, t, "logout/"+ref, true); e != nil {
			return e
		}
		if e := put(c, t, "logout_pending/"+ref, logoutPending{SessionRef: ref, At: at}); e != nil {
			return e
		}
		if e := pushWork(c, t, workLogouts, workItem{Ref: ref}); e != nil {
			return e
		}
		if e := put(c, t, "e/logout/"+ref+"/pending", true); e != nil {
			return e
		}
		if e := l.enqueueSessionLogoutJobs(c, t, ref, st.Subject); e != nil {
			return e
		}
		if e := l.emit(c, t, EventSessionLogoutPending, ref, at); e != nil {
			return e
		}
		out = st
		return nil
	})
	return out, e
}

// CompleteLogout clears the pending logout marker after the host has terminated
// the exact sessionRef, while preserving the revocation barrier f/<ref>.
func (l Ledger) CompleteLogout(c context.Context, ref string, at time.Time) error {
	if ref == "" {
		return ErrDenied
	}
	return Update(c, l.Store, func(t Tx) error {
		if e := t.Delete(c, "logout/"+ref); e != nil {
			return e
		}
		if e := t.Delete(c, "logout_pending/"+ref); e != nil {
			return e
		}
		if e := put(c, t, "e/logout/"+ref+"/ended", at); e != nil {
			return e
		}
		return l.emit(c, t, EventSessionEnded, ref, at)
	})
}

// LogoutPending reports whether host session termination is still pending for ref.
func (l Ledger) LogoutPending(c context.Context, ref string) (bool, error) {
	if ref == "" {
		return false, nil
	}
	_, e := l.Store.Get(c, "logout_pending/"+ref)
	if errors.Is(e, ErrNotFound) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	return true, nil
}

// RetryEndSession retries terminating the exact pending sessionRef without
// affecting any newly created session. If End fails again, the revocation
// barrier and pending marker remain intact.
func (l Ledger) RetryEndSession(c context.Context, ref string, end func(context.Context, string) error) error {
	if ref == "" || end == nil {
		return ErrDenied
	}
	pending, err := l.LogoutPending(c, ref)
	if err != nil {
		return err
	}
	if !pending {
		return nil
	}
	if err := end(c, ref); err != nil {
		return err
	}
	return l.CompleteLogout(c, ref, l.now())
}
