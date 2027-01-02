package ledger

import (
	"context"
	"reflect"
	"slices"
	"time"

	"github.com/apus-run/authxly/model"
	"github.com/apus-run/authxly/store"
)

// AccessToken preserves the grant ceiling separately from effective scopes.
type AccessToken struct {
	model.Grant
	Scopes  []string
	Expires time.Time
	Act     *model.Actor
}

// Access returns only the permissions issued to this credential.
func (a AccessToken) Access() model.Access {
	return model.Access{ClientRevision: a.ClientRevision, Subject: a.Subject, ClientID: a.ClientID, Audience: a.Audience, Scopes: slices.Clone(a.Scopes)}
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
	var local store.Store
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

func (l Ledger) externalClient(ctx context.Context, id model.ClientID) (model.Client, error) {
	if !l.external() {
		return model.Client{}, nil
	}
	v, found, err := ResolveClient(ctx, l.Registry, id)
	if err != nil {
		return model.Client{}, err
	}
	if !found {
		return model.Client{}, model.ErrDenied
	}
	return v, nil
}

func clientAt(ctx context.Context, r store.Reader, id model.ClientID, external model.Client) (model.Client, bool, error) {
	if external.ID != "" {
		return external, true, nil
	}
	var v model.Client
	ok, err := load(ctx, r, "client/"+string(id), &v)
	return v, ok, err
}

// Check the selected directory exactly once: local registrations in the
// transaction, external registrations before a write or after a read.
func (l Ledger) registered(ctx context.Context, r store.Reader, b model.Grant) (bool, error) {
	mode := l.directory()
	if b.Issuer != l.Issuer || !mode.accepts(b.External) {
		return false, nil
	}
	if mode == externalDirectory || b.Standalone {
		return true, nil
	}
	v, found, err := clientAt(ctx, r, b.ClientID, model.Client{})
	return found && b.MatchesClient(v), err
}

func (l Ledger) externalGrantCurrent(ctx context.Context, g model.Grant) (bool, error) {
	if !l.external() {
		return true, nil
	}
	v, found, err := ResolveClient(ctx, l.Registry, g.ClientID)
	return found && g.MatchesClient(v), err
}

func (l Ledger) bind(ctx context.Context, t store.Tx, ref string, a model.Access, redirect string, kind model.GrantType, external model.Client) (model.Grant, bool, error) {
	if a.Subject == "" || a.ClientID == "" || a.Audience == "" || len(a.Scopes) == 0 {
		return model.Grant{}, false, model.ErrDenied
	}
	var sub subjectState
	if _, err := load(ctx, t, "subject/"+string(a.Subject), &sub); err != nil || sub.Disabled {
		return model.Grant{}, false, err
	}
	v, found, err := clientAt(ctx, t, a.ClientID, external)
	if err != nil {
		return model.Grant{}, false, err
	}
	if !found || a.ClientRevision != "" && a.ClientRevision != v.Revision || !v.Allows(kind, a.Audience, a.Scopes) {
		return model.Grant{}, false, nil
	}
	if kind == model.GrantTypeAuthorizationCode && !v.MatchesRedirect(redirect) {
		return model.Grant{}, false, nil
	}
	if ref != "" {
		if b, err := blocked(ctx, t, ref); err != nil || b {
			return model.Grant{}, false, err
		}
	}
	refresh := slices.Contains(v.GrantTypes, model.GrantTypeRefreshToken)
	if kind == model.GrantTypeAuthorizationCode && slices.Contains(a.Scopes, "offline_access") && !refresh {
		return model.Grant{}, false, nil
	}
	return model.Grant{
		External:        external.ID != "",
		Refresh:         refresh,
		Subject:         a.Subject,
		SessionRef:      model.SessionRef(ref),
		ClientID:        a.ClientID,
		GrantType:       kind,
		Issuer:          l.Issuer,
		Audience:        a.Audience,
		Scopes:          slices.Clone(a.Scopes),
		RedirectURI:     redirect,
		ClientRevision:  v.Revision,
		SecurityEpoch:   v.EffectiveEpoch(),
		SubjectRevision: sub.Revision,
	}, true, nil
}

// updateClient pins a request to the registration checked by the adapter.
// Only ID and Revision are trusted as inputs. Re-read permissions from the
// selected registry, inside the transaction for a local directory.
func (l Ledger) updateClient(ctx context.Context, expected model.Client, kind model.GrantType, fn func(store.Tx, model.Client) error) error {
	if expected.ID == "" || expected.Revision == "" {
		return model.ErrDenied
	}
	external, err := l.externalClient(ctx, expected.ID)
	if err != nil {
		return err
	}
	return l.Store.Update(ctx, func(t store.Tx) error {
		v, found, err := clientAt(ctx, t, expected.ID, external)
		if err != nil {
			return err
		}
		if !found || !v.Enabled || v.Revision != expected.Revision || !slices.Contains(v.GrantTypes, kind) {
			return model.ErrDenied
		}
		return fn(t, v)
	})
}

func (l Ledger) External() bool { return l.external() }
