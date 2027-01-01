package ledger

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/apus-run/authxly/model"
	"github.com/apus-run/authxly/store"
)

type logoutPending struct {
	SessionRef string
	At         time.Time
}

// BeginLogin records a one-shot login or reauthentication interaction bound to a browser cookie digest.
func (l Ledger) BeginLogin(c context.Context, id, browser string, client model.Client, audience, query string, force bool, maxAge *time.Duration, at time.Time) error {
	if id == "" || browser == "" || query == "" {
		return model.ErrDenied
	}
	return l.updateClient(c, client, model.GrantTypeAuthorizationCode, func(t store.Tx, v model.Client) error {
		return t.PutInteraction(c, model.Interaction{
			ID:        model.InteractionID(id),
			CreatedAt: at,
			ExpiresAt: at.Add(model.InteractionTTL),
			Login: &model.LoginState{
				Issuer:         l.Issuer,
				Audience:       audience,
				ClientID:       v.ID,
				ClientRevision: v.Revision,
				Query:          query,
				Browser:        browser,
				Force:          force,
				MaxAge:         maxAge,
				At:             at,
			},
		})
	})
}

// PeekLogin reads an active login interaction matching the browser binding digest.
func (l Ledger) PeekLogin(c context.Context, id, browser string) (model.LoginState, bool, error) {
	if id == "" || browser == "" {
		return model.LoginState{}, false, nil
	}
	var out model.LoginState
	var found bool
	e := l.Store.View(c, func(r store.Reader) error {
		var err error
		out, found, err = loadLogin(c, r, id, browser, l.now())
		return err
	})
	if e != nil || !found {
		return model.LoginState{}, false, e
	}
	registry := l.Registry
	if registry == nil {
		registry = l
	}
	v, ok, err := ResolveClient(c, registry, out.ClientID)
	if err != nil || !ok || v.Revision != out.ClientRevision || !slices.Contains(v.GrantTypes, model.GrantTypeAuthorizationCode) {
		return model.LoginState{}, false, err
	}
	return out, true, nil
}

func loadLogin(c context.Context, r store.Reader, id, browser string, now time.Time) (model.LoginState, bool, error) {
	v, err := r.Interaction(c, model.InteractionID(id))
	if errors.Is(err, model.ErrNotFound) {
		return model.LoginState{}, false, nil
	}
	if err != nil || v.Login == nil || v.Login.Browser != browser || !now.Before(v.ExpiresAt) {
		return model.LoginState{}, false, err
	}
	return *v.Login, true, nil
}

// CompleteLogin atomically consumes a login interaction, creates pending consent
// and emits EventInteractionStarted. The stored login time determines expiry.
// The at parameter is retained for compatibility and ignored.
func (l Ledger) CompleteLogin(c context.Context, loginID, browser, consentID, ref, proof, q string, at time.Time, a model.Access, redirect string) error {
	if loginID == "" || browser == "" || !validGrantInput(consentID, ref, a, redirect) {
		return model.ErrDenied
	}
	cl, err := l.externalClient(c, a.ClientID)
	if err != nil {
		return err
	}
	return l.Store.Update(c, func(t store.Tx) error {
		st, ok, e := loadLogin(c, t, loginID, browser, l.now())
		if e != nil {
			return e
		}
		if !ok || st.ClientID != a.ClientID {
			return model.ErrDenied
		}
		if a.ClientRevision != "" && a.ClientRevision != st.ClientRevision {
			return model.ErrDenied
		}
		request := a
		request.ClientRevision = st.ClientRevision
		if err := t.DeleteInteraction(c, model.InteractionID(loginID)); err != nil {
			return err
		}
		p := model.Interaction{Consent: &model.ConsentState{Grant: model.Grant{SessionRef: model.SessionRef(ref)}, Proof: proof, Query: q}, CreatedAt: st.At}
		return l.beginAccess(c, t, consentID, p, request, redirect, cl)
	})
}

// BeginLogoutConfirm stores a one-shot logout confirmation bound to browser, session and CSRF proof.
func (l Ledger) BeginLogoutConfirm(c context.Context, id, ref, sub, browser, proof, clientID, redirectURI, state string, at time.Time) error {
	if id == "" || ref == "" || sub == "" || browser == "" || proof == "" {
		return model.ErrDenied
	}
	return l.Store.Update(c, func(t store.Tx) error {
		return t.PutInteraction(c, model.Interaction{
			ID:        model.InteractionID(id),
			CreatedAt: at,
			ExpiresAt: at.Add(model.InteractionTTL),
			Logout: &model.LogoutState{
				SessionRef:  model.SessionRef(ref),
				Subject:     model.SubjectID(sub),
				Browser:     browser,
				Proof:       proof,
				ClientID:    model.ClientID(clientID),
				RedirectURI: redirectURI,
				State:       state,
				At:          at,
			},
		})
	})
}

func (l Ledger) consumeLogout(c context.Context, t store.Tx, id, ref, browser, proof string) (model.LogoutState, error) {
	v, err := t.Interaction(c, model.InteractionID(id))
	if err != nil && !errors.Is(err, model.ErrNotFound) {
		return model.LogoutState{}, err
	}
	st := v.Logout
	if st == nil || string(st.SessionRef) != ref || st.Browser != browser || st.Proof != proof || !l.now().Before(v.ExpiresAt) {
		return model.LogoutState{}, model.ErrDenied
	}
	return *st, t.DeleteInteraction(c, v.ID)
}

// CancelLogout consumes a logout confirmation without revoking grants or sessions.
func (l Ledger) CancelLogout(c context.Context, id, ref, browser, proof string) error {
	if id == "" || ref == "" || browser == "" || proof == "" {
		return model.ErrDenied
	}
	return l.Store.Update(c, func(t store.Tx) error { _, err := l.consumeLogout(c, t, id, ref, browser, proof); return err })
}

// ConfirmLogout atomically consumes the logout confirmation, sets the session
// revocation barrier (f/<ref>), and records logout_pending/<ref> until the host
// finishes terminating the exact session.
func (l Ledger) ConfirmLogout(c context.Context, id, ref, browser, proof string, at time.Time) (model.LogoutState, error) {
	if id == "" || ref == "" || browser == "" || proof == "" {
		return model.LogoutState{}, model.ErrDenied
	}
	var out model.LogoutState
	e := l.Store.Update(c, func(t store.Tx) error {
		st, e := l.consumeLogout(c, t, id, ref, browser, proof)
		if e != nil {
			return e
		}
		if ended, err := blocked(c, t, ref); err != nil {
			return err
		} else if ended {
			return model.ErrDenied
		}
		if err := l.startLogout(c, t, ref, string(st.Subject), at); err != nil {
			return err
		}
		out = st
		return nil
	})
	if e != nil {
		return model.LogoutState{}, e
	}
	return out, nil
}

// Both administrative and browser logout block the session before calling
// the host. Only completion can emit session.ended.
func (l Ledger) startLogout(c context.Context, t store.Tx, ref, subject string, at time.Time) error {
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
	if e := l.enqueueSessionLogoutJobs(c, t, ref, subject); e != nil {
		return e
	}
	return l.emit(c, t, model.EventSessionLogoutPending, ref, at)
}

// CompleteLogout clears the pending logout marker after the host has terminated
// the exact sessionRef, while preserving the revocation barrier f/<ref>.
func (l Ledger) CompleteLogout(c context.Context, ref string, at time.Time) error {
	if ref == "" {
		return model.ErrDenied
	}
	return l.Store.Update(c, func(t store.Tx) error {
		if _, err := t.State().Get(c, "logout_pending/"+ref); errors.Is(err, model.ErrNotFound) {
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
		return l.emit(c, t, model.EventSessionEnded, ref, at)
	})
}

// LogoutPending reports whether host session termination is still pending for ref.
func (l Ledger) LogoutPending(c context.Context, ref string) (bool, error) {
	if ref == "" {
		return false, nil
	}
	var pending bool
	err := l.Store.View(c, func(r store.Reader) error {
		for _, prefix := range []string{"logout_pending/", "logout/"} {
			_, err := r.State().Get(c, prefix+ref)
			if err == nil {
				pending = true
				return nil
			}
			if !errors.Is(err, model.ErrNotFound) {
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
func (l Ledger) RetryLogout(c context.Context, ref string, end model.EndSession) error {
	result := l.retryLogout(c, ref, end)
	if result.storage != nil {
		return result.storage
	}
	return result.failure
}

func (l Ledger) retryLogout(c context.Context, ref string, end model.EndSession) deliveryResult {
	if ref == "" || end == nil {
		return deliveryResult{storage: model.ErrDenied}
	}
	pending, err := l.LogoutPending(c, ref)
	if err != nil || !pending {
		return deliveryResult{storage: err, noCallback: true}
	}
	// A successful pending lookup can still consume the callback budget.
	if err := context.Cause(c); err != nil {
		return deliveryResult{storage: err, noCallback: true}
	}
	if err := end(c, model.SessionRef(ref)); err != nil {
		return deliveryResult{failure: err}
	}
	return deliveryResult{storage: l.CompleteLogout(c, ref, l.now())}
}
