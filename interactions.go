package authxly

import (
	"context"

	"github.com/apus-run/authxly/internal/interaction"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/model"
)

const EndpointResume = model.EndpointResume

type PromptKind = model.PromptKind

const (
	PromptLogin          = model.PromptLogin
	PromptReauthenticate = model.PromptReauthenticate
	PromptConsent        = model.PromptConsent
)

// Prompt contains ID, Kind, ClientID and Audience. Consent adds Subject and Scopes.
// Force and MaxAge describe the required authentication. Use FormPrompt
// when rendering the HTTP adapter's Action and CSRF fields.
type Prompt = model.Prompt

// Completion.ResumeURL is a one-use return URL for the deciding browser.
// Never log it or send it to a relying party.
type Completion = model.Completion

// Interactions is for trusted host code. The host authenticates the user and
// protects its own decision endpoints. Only the original browser can resume.
type Interactions interface {
	Get(context.Context, InteractionID) (Prompt, error)
	Login(context.Context, InteractionID, Identity) (Completion, error)
	Approve(context.Context, InteractionID, Identity, GrantDecision) (Completion, error)
	Deny(context.Context, InteractionID, Identity) (Completion, error)
}

func newInteractions(c Config) Interactions {
	db := ledger.Ledger{Issuer: c.Issuer, Store: c.Store, Registry: c.Clients}
	svc := interaction.NewService(db, c.Audience, c.Policy, c.Status, c.Consents, c.Tokens.Refresh)
	svc.Resources = c.Resources
	return &svc
}
