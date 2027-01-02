package model

import (
	"time"
)

const InteractionTTL = 10 * time.Minute

// LoginState holds a short-lived pending login or reauthentication interaction.
type LoginState struct {
	Issuer, Audience string
	ClientID         ClientID
	ClientRevision   string
	Query            string
	Browser          string
	Force            bool
	MaxAge           *time.Duration
	At               time.Time
}

// LogoutState holds a short-lived logout confirmation record bound to one browser and session.
type LogoutState struct {
	SessionRef  SessionRef
	Subject     SubjectID
	Browser     string
	Proof       string
	ClientID    ClientID
	RedirectURI string
	State       string
	At          time.Time
}
