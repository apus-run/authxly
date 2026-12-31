// Package interaction coordinates login and consent without an HTTP dependency.
package interaction

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"time"

	"github.com/apus-run/authxly/internal/ledger"
)

type PromptKind string

const (
	PromptLogin          PromptKind = "login"
	PromptReauthenticate PromptKind = "reauthenticate"
	PromptConsent        PromptKind = "consent"
	ResumePath                      = "/interaction/resume"
)

type Prompt struct {
	ID                string
	Kind              PromptKind
	ClientID, Subject string
	Scopes            []string
	Force             bool
	MaxAge            *time.Duration
}
type Completion struct{ ResumeURL string }

type Service struct {
	DB                ledger.Ledger
	Audience          string
	Policy            ledger.Policy
	Status            ledger.SessionStatus
	Remember, Offline bool
}

func (s *Service) read(ctx context.Context, id string) (ledger.Interaction, error) {
	var row ledger.Interaction
	if id == "" {
		return row, ledger.ErrDenied
	}
	err := s.DB.Store.View(ctx, func(r ledger.Reader) error {
		var err error
		row, err = r.Interaction(ctx, ledger.InteractionID(Digest(id)))
		return err
	})
	if err != nil {
		if errors.Is(err, ledger.ErrNotFound) && !errors.Is(err, ledger.ErrCommitUnknown) {
			return ledger.Interaction{}, ledger.ErrDenied
		}
		return ledger.Interaction{}, err
	}
	if !time.Now().Before(row.ExpiresAt) {
		return ledger.Interaction{}, &ledger.Denial{Reason: ledger.ReasonExpired}
	}
	switch {
	case row.Login != nil && row.Login.Issuer == s.DB.Issuer && row.Login.Audience == s.Audience:
	case row.Consent != nil && row.Consent.Grant.Issuer == s.DB.Issuer && row.Consent.Grant.Audience == s.Audience:
	default:
		return ledger.Interaction{}, ledger.ErrDenied
	}
	return row, nil
}

func loginPrompt(id string, st *ledger.LoginState) Prompt {
	kind := PromptLogin
	if st.Force || st.MaxAge != nil {
		kind = PromptReauthenticate
	}
	return Prompt{ID: id, Kind: kind, ClientID: st.ClientID, Force: st.Force, MaxAge: st.MaxAge}
}

func (s *Service) Get(ctx context.Context, id ledger.InteractionID) (Prompt, error) {
	row, err := s.read(ctx, string(id))
	if err != nil {
		return Prompt{}, err
	}
	return s.prompt(ctx, string(id), row)
}

func (s *Service) prompt(ctx context.Context, id string, row ledger.Interaction) (Prompt, error) {
	if row.Resume != nil {
		return Prompt{}, ledger.ErrDenied
	}
	if st := row.Login; st != nil {
		if _, ok, err := s.DB.PeekLogin(ctx, string(row.ID), st.Browser); err != nil {
			return Prompt{}, err
		} else if !ok {
			return Prompt{}, &ledger.Denial{Reason: ledger.ReasonClientChanged}
		}
		return loginPrompt(string(id), st), nil
	}
	if row.Consent.Confirmation != nil {
		return Prompt{}, ledger.ErrDenied
	}
	g := row.Consent.Grant
	if raw, _, err := s.DB.Pending(ctx, string(row.ID), string(g.SessionRef), row.Consent.Proof); err != nil {
		return Prompt{}, err
	} else if raw == "" {
		return Prompt{}, ledger.ErrDenied
	}
	if err := s.bound(ctx, string(g.SessionRef), g.Access()); err != nil {
		return Prompt{}, err
	}
	return Prompt{ID: string(id), Kind: PromptConsent, ClientID: string(g.ClientID), Subject: string(g.Subject), Scopes: slices.Clone(g.Scopes)}, nil
}

func (s *Service) Login(ctx context.Context, id ledger.InteractionID, who ledger.Identity) (Completion, error) {
	row, err := s.read(ctx, string(id))
	if err != nil {
		return Completion{}, err
	}
	st := row.Login
	if st == nil || row.Resume != nil {
		return Completion{}, ledger.ErrDenied
	}
	if _, ok, err := s.DB.PeekLogin(ctx, string(row.ID), st.Browser); err != nil {
		return Completion{}, err
	} else if !ok {
		return Completion{}, &ledger.Denial{Reason: ledger.ReasonClientChanged}
	}
	if err := checkLogin(string(id), st, who); err != nil {
		return Completion{}, err
	}
	if ok, err := s.Status.Active(ctx, who.SessionRef, who.Subject); err != nil {
		return Completion{}, err
	} else if !ok {
		return Completion{}, &ledger.Denial{Reason: ledger.ReasonSessionInactive}
	}
	return s.stage(ctx, id, row, ledger.Continuation{Subject: who.Subject, SessionRef: who.SessionRef, AuthTime: who.AuthTime})
}

func checkLogin(id string, st *ledger.LoginState, who ledger.Identity) error {
	// AuthTime in upstream assertions may have only second precision.
	now := time.Now()
	renewed := st.Force || st.MaxAge != nil && *st.MaxAge == 0
	if !who.SatisfiesAuth(id, st.Force, st.MaxAge, now) || renewed && who.AuthTime.Unix() < st.At.Unix() {
		return &ledger.Denial{Reason: ledger.ReasonReauthentication}
	}
	return nil
}

func (s *Service) Approve(ctx context.Context, id ledger.InteractionID, who ledger.Identity, d ledger.GrantDecision) (Completion, error) {
	d.Scopes = slices.Clone(d.Scopes)
	return s.consent(ctx, id, who, &d)
}

func (s *Service) Deny(ctx context.Context, id ledger.InteractionID, who ledger.Identity) (Completion, error) {
	return s.consent(ctx, id, who, nil)
}

func (s *Service) consent(ctx context.Context, id ledger.InteractionID, who ledger.Identity, d *ledger.GrantDecision) (Completion, error) {
	row, err := s.read(ctx, string(id))
	if err != nil {
		return Completion{}, err
	}
	p := row.Consent
	if row.Resume != nil || p == nil || p.Confirmation != nil || !who.SatisfiesAuth("", false, nil, time.Now()) || string(p.Grant.Subject) != who.Subject || string(p.Grant.SessionRef) != who.SessionRef {
		return Completion{}, ledger.ErrDenied
	}
	a, err := s.pending(ctx, string(id), p.Proof, who)
	if err != nil {
		return Completion{}, err
	}
	c := ledger.Continuation{Subject: who.Subject, SessionRef: who.SessionRef, Deny: d == nil}
	if d != nil {
		if err := s.selectScopes(ctx, &a, *d); err != nil {
			return Completion{}, err
		}
		c.Decision = *d
	}
	return s.stage(ctx, id, row, c)
}

// Move the interaction to an unguessable key. Neither the original handle nor
// the verifier is persisted. Redemption consumes this key in the same commit
// as the next step, so a failed binding check never burns a valid decision.
func resumeHandle(id, verifier string) string { return Digest("resume\x00" + id + "\x00" + verifier) }
func (s *Service) stage(ctx context.Context, id ledger.InteractionID, row ledger.Interaction, c ledger.Continuation) (Completion, error) {
	verifier := RandomToken()
	key := ledger.InteractionID(Digest(resumeHandle(string(id), verifier)))
	err := s.DB.Store.Update(ctx, func(t ledger.Tx) error {
		current, err := t.Interaction(ctx, row.ID)
		if errors.Is(err, ledger.ErrNotFound) && !errors.Is(err, ledger.ErrCommitUnknown) {
			return ledger.ErrDenied
		}
		if err != nil {
			return err
		}
		if current.Resume != nil || !current.CreatedAt.Equal(row.CreatedAt) || !time.Now().Before(current.ExpiresAt) || current.Consent != nil && current.Consent.Confirmation != nil {
			return ledger.ErrDenied
		}
		if err = t.DeleteInteraction(ctx, row.ID); err != nil {
			return err
		}
		current.ID = key
		current.Resume = &c
		return t.PutInteraction(ctx, current)
	})
	if err != nil {
		return Completion{}, err
	}
	q := url.Values{"id": {string(id)}, "verifier": {verifier}}
	return Completion{ResumeURL: s.DB.Issuer + ResumePath + "?" + q.Encode()}, nil
}

func (f *Flow) Resume(ctx context.Context, id, verifier, proof string, who ledger.Identity) (string, error) {
	if id == "" || verifier == "" || proof == "" {
		return "", ledger.ErrDenied
	}
	handle := resumeHandle(id, verifier)
	row, err := f.read(ctx, handle)
	if err != nil {
		return "", err
	}
	c := row.Resume
	if c == nil || who.Subject != c.Subject || who.SessionRef != c.SessionRef {
		return "", ledger.ErrDenied
	}
	if row.Login != nil {
		if !c.AuthTime.Equal(who.AuthTime) {
			return "", ledger.ErrDenied
		}
		who.ReauthenticatedFor = id
		return f.login(ctx, handle, id, proof, who)
	}
	if c.Deny {
		return f.Refuse(ctx, handle, proof, who)
	}
	return f.Accept(ctx, handle, proof, who, c.Decision)
}
