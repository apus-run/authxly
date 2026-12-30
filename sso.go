package authxly

import (
	"context"
	"errors"
	"slices"
	"time"
)

const InteractionTTL = 10 * time.Minute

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
		return t.PutInteraction(c, Interaction{ID: InteractionID(id), CreatedAt: at, ExpiresAt: at.Add(InteractionTTL), Login: &LoginState{
			ClientID: v.ID, ClientRevision: v.Revision,
			Query:   query,
			Browser: browser,
			Force:   force,
			MaxAge:  maxAge,
			At:      at,
		}})
	})
}

// PeekLogin reads an active login interaction matching the browser binding digest.
func (l Ledger) PeekLogin(c context.Context, id, browser string) (LoginState, bool, error) {
	if id == "" || browser == "" {
		return LoginState{}, false, nil
	}
	var out LoginState
	var found bool
	e := l.Store.View(c, func(r Reader) error {
		var err error
		out, found, err = loadLogin(c, r, id, browser, l.now())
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

func loadLogin(c context.Context, r Reader, id, browser string, now time.Time) (LoginState, bool, error) {
	v, err := r.Interaction(c, InteractionID(id))
	if errors.Is(err, ErrNotFound) {
		return LoginState{}, false, nil
	}
	if err != nil || v.Login == nil || v.Login.Browser != browser || !now.Before(v.ExpiresAt) {
		return LoginState{}, false, err
	}
	return *v.Login, true, nil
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
	return l.Store.Update(c, func(t Tx) error {
		st, ok, e := loadLogin(c, t, loginID, browser, l.now())
		if e != nil {
			return e
		}
		if !ok || st.ClientID != a.ClientID {
			return ErrDenied
		}
		if a.ClientRevision != "" && a.ClientRevision != st.ClientRevision {
			return ErrDenied
		}
		request := a
		request.ClientRevision = st.ClientRevision
		if err := t.DeleteInteraction(c, InteractionID(loginID)); err != nil {
			return err
		}
		p := Interaction{Consent: &ConsentState{Grant: Grant{SessionRef: SessionRef(ref)}, Proof: proof, Query: q}, CreatedAt: st.At}
		return l.beginAccess(c, t, consentID, p, request, redirect, cl)
	})
}

// BeginLogoutConfirm stores a one-shot logout confirmation bound to browser, session and CSRF proof.
func (l Ledger) BeginLogoutConfirm(c context.Context, id, ref, sub, browser, proof, clientID, redirectURI, state string, at time.Time) error {
	if id == "" || ref == "" || sub == "" || browser == "" || proof == "" {
		return ErrDenied
	}
	return l.Store.Update(c, func(t Tx) error {
		return t.PutInteraction(c, Interaction{ID: InteractionID(id), CreatedAt: at, ExpiresAt: at.Add(InteractionTTL), Logout: &LogoutState{
			SessionRef:  ref,
			Subject:     sub,
			Browser:     browser,
			Proof:       proof,
			ClientID:    clientID,
			RedirectURI: redirectURI,
			State:       state,
			At:          at,
		}})
	})
}

func (l Ledger) consumeLogout(c context.Context, t Tx, id, ref, browser, proof string) (LogoutState, error) {
	v, err := t.Interaction(c, InteractionID(id))
	if err != nil && !errors.Is(err, ErrNotFound) {
		return LogoutState{}, err
	}
	st := v.Logout
	if st == nil || st.SessionRef != ref || st.Browser != browser || st.Proof != proof || !l.now().Before(v.ExpiresAt) {
		return LogoutState{}, ErrDenied
	}
	return *st, t.DeleteInteraction(c, v.ID)
}

// CancelLogout consumes a logout confirmation without revoking grants or sessions.
func (l Ledger) CancelLogout(c context.Context, id, ref, browser, proof string) error {
	if id == "" || ref == "" || browser == "" || proof == "" {
		return ErrDenied
	}
	return l.Store.Update(c, func(t Tx) error { _, err := l.consumeLogout(c, t, id, ref, browser, proof); return err })
}

// ConfirmLogout atomically consumes the logout confirmation, sets the session
// revocation barrier (f/<ref>), and records logout_pending/<ref> until the host
// finishes terminating the exact session.
func (l Ledger) ConfirmLogout(c context.Context, id, ref, browser, proof string, at time.Time) (LogoutState, error) {
	if id == "" || ref == "" || browser == "" || proof == "" {
		return LogoutState{}, ErrDenied
	}
	var out LogoutState
	e := l.Store.Update(c, func(t Tx) error {
		st, e := l.consumeLogout(c, t, id, ref, browser, proof)
		if e != nil {
			return e
		}
		if ended, err := blocked(c, t, ref); err != nil {
			return err
		} else if ended {
			return ErrDenied
		}
		if err := l.startLogout(c, t, ref, st.Subject, at); err != nil {
			return err
		}
		out = st
		return nil
	})
	if e != nil {
		return LogoutState{}, e
	}
	return out, nil
}

// Both administrative and browser logout block the session before calling
// the host. Only completion can emit session.ended.
func (l Ledger) startLogout(c context.Context, t Tx, ref, subject string, at time.Time) error {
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
	if e := l.enqueueSessionLogoutJobs(c, t, ref, subject); e != nil {
		return e
	}
	return l.emit(c, t, EventSessionLogoutPending, ref, at)
}

// CompleteLogout clears the pending logout marker after the host has terminated
// the exact sessionRef, while preserving the revocation barrier f/<ref>.
func (l Ledger) CompleteLogout(c context.Context, ref string, at time.Time) error {
	if ref == "" {
		return ErrDenied
	}
	return l.Store.Update(c, func(t Tx) error {
		if _, err := t.State().Get(c, "logout_pending/"+ref); errors.Is(err, ErrNotFound) {
			// Legacy administrative jobs have only logout/ and already
			// emitted session.ended. Repeated acknowledgements are no-ops.
			return t.StateTx().Delete(c, "logout/"+ref)
		} else if err != nil {
			return err
		}
		if e := t.StateTx().Delete(c, "logout/"+ref); e != nil {
			return e
		}
		if e := t.StateTx().Delete(c, "logout_pending/"+ref); e != nil {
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
	var pending bool
	err := l.Store.View(c, func(r Reader) error {
		for _, prefix := range []string{"logout_pending/", "logout/"} {
			_, err := r.State().Get(c, prefix+ref)
			if err == nil {
				pending = true
				return nil
			}
			if !errors.Is(err, ErrNotFound) {
				return err
			}
		}
		return nil
	})
	return pending && err == nil, err
}

// RetryLogout retries terminating the exact pending sessionRef without
// affecting any newly created session. If End fails again, the revocation
// barrier and pending marker remain intact.
func (l Ledger) RetryLogout(c context.Context, ref string, end EndSession) error {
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
