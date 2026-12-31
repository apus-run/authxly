package authxly

import (
	"context"

	"github.com/apus-run/authxly/internal/check"
	"github.com/apus-run/authxly/internal/interaction"
	"github.com/apus-run/authxly/internal/ledger"
)

const EndpointResume = ledger.EndpointResume

type PromptKind = interaction.PromptKind

const (
	PromptLogin          = interaction.PromptLogin
	PromptReauthenticate = interaction.PromptReauthenticate
	PromptConsent        = interaction.PromptConsent
)

// Prompt contains ID, Kind and ClientID. Consent adds Subject and Scopes.
// Force and MaxAge describe the required authentication. Use FormPrompt
// when rendering the HTTP adapter's Action and CSRF fields.
type Prompt = interaction.Prompt

// Completion.ResumeURL is a one-use return URL for the deciding browser.
// Never log it or send it to a relying party.
type Completion = interaction.Completion

// Interactions is for trusted host code. The host authenticates the user and
// protects its own decision endpoints. Only the original browser can resume.
type Interactions interface {
	Get(context.Context, InteractionID) (Prompt, error)
	Login(context.Context, InteractionID, Identity) (Completion, error)
	Approve(context.Context, InteractionID, Identity, GrantDecision) (Completion, error)
	Deny(context.Context, InteractionID, Identity) (Completion, error)
}

// NewInteractions uses the same store, registry and policy as the HTTP provider.
// Share an explicit ClientRegistry when using an external or static directory.
func NewInteractions(issuer, audience string, h Dependencies) (Interactions, error) {
	registry := h.Registry()
	if _, err := ParseIssuer(issuer); err != nil || audience == "" || check.Nil(h.Store) || check.Nil(registry) ||
		check.Nil(h.Browser.Status) || check.Nil(h.Browser.Policy) {
		return nil, ErrInvalid
	}
	return &interaction.Service{
		DB:       ledger.Ledger{Issuer: issuer, Store: h.Store, Registry: registry},
		Audience: audience,
		Policy:   h.Browser.Policy,
		Status:   h.Browser.Status,
		Remember: h.Browser.Consents != nil,
		Offline:  h.Tokens.Refresh != nil,
	}, nil
}
