// Package interaction coordinates login and consent without an HTTP dependency.
package interaction

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"time"

	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/model"
	"github.com/apus-run/authxly/store"
)

const ResumePath = "/interaction/resume"

type Service struct {
	DB                ledger.Ledger
	Audience          string
	Resources         []string
	Policy            model.Policy
	Status            model.SessionStatus
	Remember, Offline bool
}

// NewService keeps the headless and browser paths on the same policy and
// feature checks. Services are values so HTTP flows can add provider hooks.
func NewService(db ledger.Ledger, audience string, policy model.Policy, status model.SessionStatus, consents model.ConsentStore, refresh *model.RefreshConfig) Service {
	return Service{DB: db, Audience: audience, Policy: policy, Status: status, Remember: consents != nil, Offline: refresh != nil}
}

func (s *Service) read(ctx context.Context, id string) (model.Interaction, error) {
	var row model.Interaction
	if id == "" {
		return row, model.ErrDenied
	}
	err := s.DB.Store.View(ctx, func(r store.Reader) error {
		var err error
		row, err = r.Interaction(ctx, model.InteractionID(Digest(id)))
		return err
	})
	if err != nil {
		if errors.Is(err, model.ErrNotFound) && !errors.Is(err, model.ErrCommitUnknown) {
			return model.Interaction{}, model.ErrDenied
		}
		return model.Interaction{}, err
	}
	if !time.Now().Before(row.ExpiresAt) {
		return model.Interaction{}, &model.Denial{Reason: model.ReasonExpired}
	}
	switch {
	case row.Login != nil && row.Login.Issuer == s.DB.Issuer && s.allows(row.Login.Audience):
	case row.Consent != nil && row.Consent.Grant.Issuer == s.DB.Issuer && s.allows(row.Consent.Grant.Audience):
	default:
		return model.Interaction{}, model.ErrDenied
	}
	return row, nil
}

func (s *Service) allows(audience string) bool {
	return audience == s.Audience || slices.Contains(s.Resources, audience)
}

// StoredAudience resolves a browser continuation before deriving the proof.
// The subsequent operation checks the proof and the selected audience again.
func (s *Service) StoredAudience(ctx context.Context, id, verifier string) (string, error) {
	if verifier != "" {
		id = resumeHandle(id, verifier)
	}
	row, err := s.read(ctx, id)
	if err != nil {
		return "", err
	}
	if row.Login != nil {
		return row.Login.Audience, nil
	}
	return row.Consent.Grant.Audience, nil
}

func loginPrompt(id string, st *model.LoginState) model.Prompt {
	kind := model.PromptLogin
	if st.Force || st.MaxAge != nil {
		kind = model.PromptReauthenticate
	}
	return model.Prompt{ID: model.InteractionID(id), Kind: kind, ClientID: st.ClientID, Audience: st.Audience, Force: st.Force, MaxAge: st.MaxAge}
}

func (s *Service) Get(ctx context.Context, id model.InteractionID) (model.Prompt, error) {
	row, err := s.read(ctx, string(id))
	if err != nil {
		return model.Prompt{}, err
	}
	return s.prompt(ctx, string(id), row)
}

func (s *Service) prompt(ctx context.Context, id string, row model.Interaction) (model.Prompt, error) {
	if row.Resume != nil {
		return model.Prompt{}, model.ErrDenied
	}
	if st := row.Login; st != nil {
		if _, ok, err := s.DB.PeekLogin(ctx, string(row.ID), st.Browser); err != nil {
			return model.Prompt{}, err
		} else if !ok {
			return model.Prompt{}, &model.Denial{Reason: model.ReasonClientChanged}
		}
		return loginPrompt(string(id), st), nil
	}
	if row.Consent.Confirmation != nil {
		return model.Prompt{}, model.ErrDenied
	}
	g := row.Consent.Grant
	if raw, _, err := s.DB.Pending(ctx, string(row.ID), string(g.SessionRef), row.Consent.Proof); err != nil {
		return model.Prompt{}, err
	} else if raw == "" {
		return model.Prompt{}, model.ErrDenied
	}
	if err := s.bound(ctx, string(g.SessionRef), g.Access()); err != nil {
		return model.Prompt{}, err
	}
	return model.Prompt{ID: model.InteractionID(id), Kind: model.PromptConsent, ClientID: g.ClientID, Audience: g.Audience, Subject: g.Subject, Scopes: slices.Clone(g.Scopes)}, nil
}

func (s *Service) Login(ctx context.Context, id model.InteractionID, who model.Identity) (model.Completion, error) {
	row, err := s.read(ctx, string(id))
	if err != nil {
		return model.Completion{}, err
	}
	st := row.Login
	if st == nil || row.Resume != nil {
		return model.Completion{}, model.ErrDenied
	}
	if _, ok, err := s.DB.PeekLogin(ctx, string(row.ID), st.Browser); err != nil {
		return model.Completion{}, err
	} else if !ok {
		return model.Completion{}, &model.Denial{Reason: model.ReasonClientChanged}
	}
	if err := checkLogin(string(id), st, who); err != nil {
		return model.Completion{}, err
	}
	if ok, err := s.Status.Active(ctx, who.SessionRef, who.Subject); err != nil {
		return model.Completion{}, err
	} else if !ok {
		return model.Completion{}, &model.Denial{Reason: model.ReasonSessionInactive}
	}
	return s.stage(ctx, id, row, model.Continuation{Subject: who.Subject, SessionRef: who.SessionRef, AuthTime: who.AuthTime})
}

func checkLogin(id string, st *model.LoginState, who model.Identity) error {
	// AuthTime in upstream assertions may have only second precision.
	now := time.Now()
	renewed := st.Force || st.MaxAge != nil && *st.MaxAge == 0
	if !who.SatisfiesAuth(model.InteractionID(id), st.Force, st.MaxAge, now) || renewed && who.AuthTime.Unix() < st.At.Unix() {
		return &model.Denial{Reason: model.ReasonReauthentication}
	}
	return nil
}

func (s *Service) Approve(ctx context.Context, id model.InteractionID, who model.Identity, d model.GrantDecision) (model.Completion, error) {
	d.Scopes = slices.Clone(d.Scopes)
	return s.consent(ctx, id, who, &d)
}

func (s *Service) Deny(ctx context.Context, id model.InteractionID, who model.Identity) (model.Completion, error) {
	return s.consent(ctx, id, who, nil)
}

func (s Service) consent(ctx context.Context, id model.InteractionID, who model.Identity, d *model.GrantDecision) (model.Completion, error) {
	row, err := s.read(ctx, string(id))
	if err != nil {
		return model.Completion{}, err
	}
	p := row.Consent
	if row.Resume != nil || p == nil || p.Confirmation != nil || !who.SatisfiesAuth("", false, nil, time.Now()) || p.Grant.Subject != who.Subject || p.Grant.SessionRef != who.SessionRef {
		return model.Completion{}, model.ErrDenied
	}
	s.Audience = p.Grant.Audience
	a, err := s.pending(ctx, string(id), p.Proof, who)
	if err != nil {
		return model.Completion{}, err
	}
	c := model.Continuation{Subject: who.Subject, SessionRef: who.SessionRef, Deny: d == nil}
	if d != nil {
		if err := s.selectScopes(ctx, &a, *d); err != nil {
			return model.Completion{}, err
		}
		c.Decision = *d
	}
	return s.stage(ctx, id, row, c)
}

// Move the interaction to an unguessable key. Neither the original handle nor
// the verifier is persisted. Redemption consumes this key in the same commit
// as the next step, so a failed binding check never burns a valid decision.
func resumeHandle(id, verifier string) string { return Digest("resume\x00" + id + "\x00" + verifier) }
func (s *Service) stage(ctx context.Context, id model.InteractionID, row model.Interaction, c model.Continuation) (model.Completion, error) {
	verifier := RandomToken()
	key := model.InteractionID(Digest(resumeHandle(string(id), verifier)))
	err := s.DB.Store.Update(ctx, func(t store.Tx) error {
		current, err := t.Interaction(ctx, row.ID)
		if errors.Is(err, model.ErrNotFound) && !errors.Is(err, model.ErrCommitUnknown) {
			return model.ErrDenied
		}
		if err != nil {
			return err
		}
		if current.Resume != nil || !current.CreatedAt.Equal(row.CreatedAt) || !time.Now().Before(current.ExpiresAt) || current.Consent != nil && current.Consent.Confirmation != nil {
			return model.ErrDenied
		}
		if err = t.DeleteInteraction(ctx, row.ID); err != nil {
			return err
		}
		current.ID = key
		current.Resume = &c
		return t.PutInteraction(ctx, current)
	})
	if err != nil {
		return model.Completion{}, err
	}
	q := url.Values{"id": {string(id)}, "verifier": {verifier}}
	return model.Completion{ResumeURL: s.DB.Issuer + ResumePath + "?" + q.Encode()}, nil
}

func (f *Flow) Resume(ctx context.Context, id, verifier, proof string, who model.Identity) (string, error) {
	if id == "" || verifier == "" || proof == "" {
		return "", model.ErrDenied
	}
	handle := resumeHandle(id, verifier)
	row, err := f.read(ctx, handle)
	if err != nil {
		return "", err
	}
	c := row.Resume
	if c == nil || who.Subject != c.Subject || who.SessionRef != c.SessionRef {
		return "", model.ErrDenied
	}
	if row.Login != nil {
		if !c.AuthTime.Equal(who.AuthTime) {
			return "", model.ErrDenied
		}
		who.ReauthenticatedFor = model.InteractionID(id)
		return f.login(ctx, handle, id, proof, who)
	}
	if c.Deny {
		return f.Refuse(ctx, handle, proof, who)
	}
	return f.Accept(ctx, handle, proof, who, c.Decision)
}
