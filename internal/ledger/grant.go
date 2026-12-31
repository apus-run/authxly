package ledger

import (
	"context"
	"reflect"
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
	return Access{ClientRevision: g.ClientRevision, Subject: string(g.Subject), ClientID: string(g.ClientID), Audience: g.Audience, Scopes: slices.Clone(g.Scopes)}
}

// AccessToken preserves the grant ceiling separately from effective scopes.
type AccessToken struct {
	Grant
	Scopes  []string
	Expires time.Time
	Act     *Actor
}

// Access returns only the permissions issued to this credential.
func (a AccessToken) Access() Access {
	return Access{ClientRevision: a.ClientRevision, Subject: string(a.Subject), ClientID: string(a.ClientID), Audience: a.Audience, Scopes: slices.Clone(a.Scopes)}
}

func (v Client) MatchesRedirect(raw string) bool {
	for _, uri := range v.RedirectURIs {
		if MatchRedirectURI(uri, raw, v.Public) {
			return true
		}
	}
	return false
}

type directoryMode uint8

const (
	implicitLocal directoryMode = iota
	sharedStore
	externalDirectory
)

// Older releases could mark a shared directory external when only one side
// was observed. Only a positively identified shared store can ignore that
// marker. An omitted directory must not substitute for an external one.
func (m directoryMode) accepts(external bool) bool {
	return m == sharedStore || external == (m == externalDirectory)
}

func (l Ledger) directory() directoryMode {
	if l.Registry == nil {
		return implicitLocal
	}
	var local Store
	switch r := l.Registry.(type) {
	case localClients:
		local = r.store
	case Ledger:
		local = r.Store
	case *Ledger:
		if r != nil {
			local = r.Store
		}
	}
	local = unobserved(local)
	if local != nil && reflect.ValueOf(local).Comparable() && local == unobserved(l.Store) {
		return sharedStore
	}
	return externalDirectory
}

func (l Ledger) external() bool { return l.directory() == externalDirectory }

func (l Ledger) externalClient(ctx context.Context, id string) (Client, error) {
	if !l.external() {
		return Client{}, nil
	}
	v, found, err := ResolveClient(ctx, l.Registry, id)
	if err != nil {
		return Client{}, err
	}
	if !found {
		return Client{}, ErrDenied
	}
	return v, nil
}

func clientAt(ctx context.Context, r Reader, id string, external Client) (Client, bool, error) {
	if external.ID != "" {
		return external, true, nil
	}
	var v Client
	ok, err := load(ctx, r, "client/"+id, &v)
	return v, ok, err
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
	return v.ID == string(g.ClientID) && v.acceptsEpoch(g.SecurityEpoch, g.ClientRevision) &&
		v.Allows(g.GrantType, g.Audience, g.Scopes) &&
		(g.GrantType != GrantTypeAuthorizationCode || v.MatchesRedirect(g.RedirectURI))
}

// Check the selected directory exactly once: local registrations in the
// transaction, external registrations before a write or after a read.
func (l Ledger) registered(ctx context.Context, r Reader, b Grant) (bool, error) {
	mode := l.directory()
	if b.Issuer != l.Issuer || !mode.accepts(b.External) {
		return false, nil
	}
	if mode == externalDirectory || b.Standalone {
		return true, nil
	}
	v, found, err := clientAt(ctx, r, string(b.ClientID), Client{})
	return found && b.MatchesClient(v), err
}

func (l Ledger) externalGrantCurrent(ctx context.Context, g Grant) (bool, error) {
	if !l.external() {
		return true, nil
	}
	v, found, err := ResolveClient(ctx, l.Registry, string(g.ClientID))
	return found && g.MatchesClient(v), err
}

func (l Ledger) bind(ctx context.Context, t Tx, ref string, a Access, redirect string, kind GrantType, external Client) (Grant, bool, error) {
	if a.Subject == "" || a.ClientID == "" || a.Audience == "" || len(a.Scopes) == 0 {
		return Grant{}, false, ErrDenied
	}
	var sub subjectState
	if _, err := load(ctx, t, "subject/"+a.Subject, &sub); err != nil || sub.Disabled {
		return Grant{}, false, err
	}
	v, found, err := clientAt(ctx, t, a.ClientID, external)
	if err != nil {
		return Grant{}, false, err
	}
	if !found || a.ClientRevision != "" && a.ClientRevision != v.Revision || !v.Allows(kind, a.Audience, a.Scopes) {
		return Grant{}, false, nil
	}
	if kind == GrantTypeAuthorizationCode && !v.MatchesRedirect(redirect) {
		return Grant{}, false, nil
	}
	if ref != "" {
		if b, err := blocked(ctx, t, ref); err != nil || b {
			return Grant{}, false, err
		}
	}
	refresh := slices.Contains(v.GrantTypes, GrantTypeRefreshToken)
	if kind == GrantTypeAuthorizationCode && slices.Contains(a.Scopes, "offline_access") && !refresh {
		return Grant{}, false, nil
	}
	return Grant{External: external.ID != "", Refresh: refresh,
		Subject: SubjectID(a.Subject), SessionRef: SessionRef(ref), ClientID: ClientID(a.ClientID), GrantType: kind, Issuer: l.Issuer,
		Audience: a.Audience, Scopes: slices.Clone(a.Scopes), RedirectURI: redirect, ClientRevision: v.Revision, SecurityEpoch: v.epoch(), SubjectRevision: sub.Revision,
	}, true, nil
}

// updateClient pins a request to the registration checked by the adapter.
// Only ID and Revision are trusted as inputs. Re-read permissions from the
// selected registry, inside the transaction for a local directory.
func (l Ledger) updateClient(ctx context.Context, expected Client, kind GrantType, fn func(Tx, Client) error) error {
	if expected.ID == "" || expected.Revision == "" {
		return ErrDenied
	}
	external, err := l.externalClient(ctx, expected.ID)
	if err != nil {
		return err
	}
	return l.Store.Update(ctx, func(t Tx) error {
		v, found, err := clientAt(ctx, t, expected.ID, external)
		if err != nil {
			return err
		}
		if !found || !v.Enabled || v.Revision != expected.Revision || !slices.Contains(v.GrantTypes, kind) {
			return ErrDenied
		}
		return fn(t, v)
	})
}
