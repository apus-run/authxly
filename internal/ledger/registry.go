package ledger

import (
	"context"
	"errors"
	"reflect"

	"github.com/apus-run/authxly/internal/check"
	"github.com/apus-run/authxly/model"
	"github.com/apus-run/authxly/store"
)

func (l Ledger) Client(ctx context.Context, id model.ClientID) (model.Client, error) {
	v, found, err := l.LookupClient(ctx, string(id))
	if err == nil && !found {
		err = model.ErrNotFound
	}
	return v, err
}

func (l Ledger) VerifySecret(ctx context.Context, id model.ClientID, secret string) error {
	return l.VerifyClientSecret(ctx, string(id), secret)
}

func ResolveClient(ctx context.Context, registry model.ClientRegistry, id model.ClientID) (model.Client, bool, error) {
	if err := ctx.Err(); err != nil {
		return model.Client{}, false, err
	}
	if check.Nil(registry) || id == "" {
		return model.Client{}, false, nil
	}
	v, err := registry.Client(ctx, model.ClientID(id))
	if errors.Is(err, model.ErrCommitUnknown) {
		return model.Client{}, false, err
	}
	if errors.Is(err, model.ErrNotFound) || errors.Is(err, model.ErrDenied) {
		return model.Client{}, false, nil
	}
	if err != nil {
		return model.Client{}, false, err
	}
	if v.ID != id || v.Enabled && (v.Revision == "" || !v.Valid()) {
		return model.Client{}, false, errors.New("authxly: invalid client registry response")
	}
	if !v.Enabled {
		return model.Client{}, false, nil
	}
	return v.Clone(), true, nil
}

type localClients struct{ store store.Store }

func (r localClients) Client(ctx context.Context, id model.ClientID) (model.Client, error) {
	return Ledger{Store: r.store}.Client(ctx, id)
}

func (r localClients) VerifySecret(ctx context.Context, id model.ClientID, secret string) error {
	return Ledger{Store: r.store}.VerifySecret(ctx, id, secret)
}

func LocalClients(s store.Store) model.ClientRegistry { return localClients{s} }

// StableStore gives a value store a shared identity before binding a local
// directory. Preserve the observation layer and never unwrap host decorators.
func StableStore(s store.Store) store.Store {
	if s == nil || reflect.ValueOf(unobserved(s)).Comparable() {
		return s
	}
	if o, ok := s.(*observedStore); ok {
		return &observedStore{Store: StableStore(o.Store), observe: o.observe}
	}
	return &struct{ store.Store }{s}
}
