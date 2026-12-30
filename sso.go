package authxly

import (
	"context"
	"errors"
	"slices"
	"time"
)

const interactionTTL = 10 * time.Minute

// LoginState holds a short-lived pending login or reauthentication interaction.
type LoginState struct {
	ClientID, ClientRevision, Query, Browser string
	Force                                    bool
	MaxAge                                   *time.Duration
	At                                       time.Time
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
func (l Ledger) BeginLogin(c context.Context, id, browser string, client Client, query string, force bool, maxAge *time.Duration, at time.Time) error {
	if id == "" || browser == "" || query == "" {
		return ErrDenied
	}
	return l.updateClient(c, client, GrantTypeAuthorizationCode, func(t Tx, v Client) error {
		if e := enqueue(c, t, "l", id, at.Add(interactionTTL)); e != nil {
			return e
		}
		return create(c, t, "l/"+id, LoginState{
			ClientID: v.ID, ClientRevision: v.Revision,
			Query:   query,
			Browser: browser,
			Force:   force,
			MaxAge:  maxAge,
			At:      at,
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
		var err error
		out, found, err = loadLogin(c, get, id, browser, l.now())
		return err
	})
	if e != nil || !found {
		return LoginState{}, false, e
	}
	registry := l.Registry
	if registry == nil {
		registry = l
	}
	v, ok, err := resolveClient(c, registry, out.ClientID)
	if err != nil || !ok || v.Revision != out.ClientRevision || !slices.Contains(v.GrantTypes, GrantTypeAuthorizationCode) {
		return LoginState{}, false, err
	}
	return out, true, nil
}

func loadLogin(c context.Context, get func(context.Context, string) ([]byte, error), id, browser string, now time.Time) (LoginState, bool, error) {
	var st LoginState
	ok, err := load(c, get, "l/"+id, &st)
	if err != nil || !ok || st.Browser != browser || !now.Before(st.At.Add(interactionTTL)) {
		return LoginState{}, false, err
	}
	return st, true, nil
}

// CompleteLogin atomically consumes a login interaction, creates pending consent
// and emits EventInteractionStarted. The stored login time determines expiry.
// The at parameter is retained for compatibility and ignored.
func (l Ledger) CompleteLogin(c context.Context, loginID, browser, consentID, ref, proof, q string, at time.Time, a Access, redirect string) error {
	if loginID == "" || browser == "" || !validGrantInput(consentID, ref, a, redirect) {
		return ErrDenied
	}
	cl, err := l.externalClient(c, a.ClientID)
	if err != nil {
		return err
	}
	return Update(c, l.Store, func(t Tx) error {
		st, ok, e := loadLogin(c, t.Get, loginID, browser, l.now())
		if e != nil {
			return e
		}
		if !ok || st.ClientID != a.ClientID {
			return ErrDenied
		}
		if a.ClientRevision != "" && a.ClientRevision != st.ClientRevision {
			return ErrDenied
		}
		a.ClientRevision = st.ClientRevision
		if err := t.Delete(c, "l/"+loginID); err != nil {
			return err
		}
		p := pending{Ref: ref, Proof: proof, Query: q, At: st.At}
		return l.beginAccess(c, t, consentID, p, a, redirect, cl)
	})
}

// BeginLogoutConfirm stores a one-shot logout confirmation bound to browser, session and CSRF proof.
func (l Ledger) BeginLogoutConfirm(c context.Context, id, ref, sub, browser, proof, clientID, redirectURI, state string, at time.Time) error {
	if id == "" || ref == "" || sub == "" || browser == "" || proof == "" {
		return ErrDenied
	}
	return Update(c, l.Store, func(t Tx) error {
		if e := enqueue(c, t, "lc", id, at.Add(interactionTTL)); e != nil {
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
		if !ok || st.SessionRef != ref || st.Browser != browser || st.Proof != proof || !l.now().Before(st.At.Add(interactionTTL)) {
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
		if !ok || st.SessionRef != ref || st.Browser != browser || st.Proof != proof || !l.now().Before(st.At.Add(interactionTTL)) {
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
