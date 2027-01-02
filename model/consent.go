package model

import (
	"context"
	"slices"
	"time"
)

// DefaultConsentTTL is used when Config.Consents is enabled and ConsentTTL is unset.
const DefaultConsentTTL = 30 * 24 * time.Hour

// ConsentKey identifies one remembered consent scope set bound to a specific
// subject, client, client revision, and audience.
type ConsentKey struct {
	External       bool
	Subject        SubjectID
	ClientID       ClientID
	ClientRevision string
	Audience       string
}

// RememberedConsent records previously granted scopes and their expiration time.
type RememberedConsent struct {
	Scopes    []string
	ExpiresAt time.Time
}

// Covers reports whether rc is unexpired at now and covers every requested scope.
func (rc RememberedConsent) Covers(requested []string, now time.Time) bool {
	if len(requested) == 0 || len(rc.Scopes) == 0 {
		return false
	}
	if !rc.ExpiresAt.IsZero() && !now.Before(rc.ExpiresAt) {
		return false
	}
	for _, sc := range requested {
		if sc == "" || !slices.Contains(rc.Scopes, sc) {
			return false
		}
	}
	return true
}

// ConsentStore persists remembered user consents keyed by subject, client,
// client revision, and audience.
type ConsentStore interface {
	Find(context.Context, ConsentKey) (RememberedConsent, bool, error)
	Save(context.Context, ConsentKey, RememberedConsent) error
	Delete(context.Context, ConsentKey) error
}
