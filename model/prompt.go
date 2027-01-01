package model

import "time"

type PromptKind string

const (
	PromptLogin          PromptKind = "login"
	PromptReauthenticate PromptKind = "reauthenticate"
	PromptConsent        PromptKind = "consent"
)

type Prompt struct {
	ID       InteractionID
	Kind     PromptKind
	ClientID ClientID
	Subject  SubjectID
	Scopes   []string
	Force    bool
	MaxAge   *time.Duration
	// Audience is the resource selected for this interaction.
	Audience string
}
type Completion struct{ ResumeURL string }
