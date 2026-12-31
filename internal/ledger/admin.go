package ledger

import (
	"context"
	"crypto/rand"

	"github.com/apus-run/authxly/model"
	"github.com/apus-run/authxly/store"
)

func (l Ledger) RevokeClientGrants(ctx context.Context, id model.ClientID) error {
	if id == "" {
		return model.ErrInvalid
	}
	return l.Store.Update(ctx, func(tx store.Tx) error {
		v, found, err := clientAt(ctx, tx, id, model.Client{})
		if err != nil {
			return err
		}
		if !found {
			return model.ErrNotFound
		}
		v.SecurityEpoch, v.Revision = rand.Text(), rand.Text()
		if err := put(ctx, tx, "client/"+string(id), v); err != nil {
			return err
		}
		return l.emit(ctx, tx, model.EventClientGrantsRevoked, string(id), l.now())
	})
}

func (l Ledger) RevokeGrants(ctx context.Context, q model.GrantQuery, reason string) (model.RevocationPage, error) {
	var out model.RevocationPage
	q.Issuer = l.Issuer
	err := l.Store.Update(ctx, func(tx store.Tx) error {
		out = model.RevocationPage{}
		page, err := tx.Grants(ctx, q)
		if err != nil {
			return err
		}
		now := l.now()
		for _, g := range page.Grants {
			if !q.Match(g) {
				return model.ErrConflict
			}
			if !g.RevokedAt.IsZero() || !now.Before(g.Deadline()) {
				continue
			}
			if err := tx.RevokeGrant(ctx, model.GrantRevocation{GrantID: g.ID, At: now, Reason: reason}); err != nil {
				return err
			}
			if err := l.emit(ctx, tx, model.EventGrantRevoked, string(g.ID), now); err != nil {
				return err
			}
			out.Revoked++
		}
		out.Next = page.Next
		return nil
	})
	if err != nil {
		return model.RevocationPage{}, err
	}
	return out, nil
}
