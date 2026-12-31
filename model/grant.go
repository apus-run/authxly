package model

import (
	"slices"
	"time"
)

// Grant is the ledger's authoritative user authorization. Protocol snapshots
// are not a source of identity, audience or scopes.
type Grant struct {
	ID                              GrantID
	Subject                         SubjectID
	SessionRef                      SessionRef
	ClientID                        ClientID
	GrantType                       GrantType
	Issuer, Audience, RedirectURI   string
	Scopes                          []string
	ClientRevision, SubjectRevision string
	SecurityEpoch                   string
	Parent                          ParentRef `json:",omitzero"`
	CreatedAt                       time.Time
	// RedeemBy is the deadline of the approval, independent of the grant lifetime.
	RedeemBy time.Time
	// ExpiresAt is fixed at activation and never extended by refresh.
	ActivatedAt, ExpiresAt, RevokedAt time.Time
	RevokeReason                      string
	FamilyID                          FamilyID
	Offline, OfflineSurvivesLogout    bool
	External, Standalone, Refresh     bool
}

// Deadline returns the expiry of the current phase.
func (g Grant) Deadline() time.Time {
	if g.ExpiresAt.IsZero() {
		return g.RedeemBy
	}
	return g.ExpiresAt
}

// Allows checks an individual token against its approved grant.
func (g Grant) Allows(audience string, scopes []string) bool {
	return g.Audience == audience && ScopeSubset(scopes, g.Scopes)
}

func (g Grant) Access() Access {
	return Access{ClientRevision: g.ClientRevision, Subject: g.Subject, ClientID: g.ClientID, Audience: g.Audience, Scopes: slices.Clone(g.Scopes)}
}

func (v Client) MatchesRedirect(raw string) bool {
	for _, uri := range v.RedirectURIs {
		if MatchRedirectURI(uri, raw, v.Public) {
			return true
		}
	}
	return false
}

// MatchesClient rechecks the current registration against the original
// authorization. Unfinished flows also pin the displayed configuration.
func (g Grant) MatchesClient(v Client) bool {
	if g.ActivatedAt.IsZero() && v.Revision != g.ClientRevision {
		return false
	}
	if g.FamilyID != "" && !slices.Contains(v.GrantTypes, GrantTypeRefreshToken) {
		return false
	}
	return v.ID == g.ClientID && v.AcceptsEpoch(g.SecurityEpoch, g.ClientRevision) &&
		v.Allows(g.GrantType, g.Audience, g.Scopes) &&
		(g.GrantType != GrantTypeAuthorizationCode || v.MatchesRedirect(g.RedirectURI))
}
