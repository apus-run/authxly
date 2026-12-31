package ledger

import (
	"context"
	"crypto/rand"
)

func (l Ledger) RevokeClientGrants(ctx context.Context, id ClientID) error {
	if id == "" {
		return ErrInvalid
	}
	return l.Store.Update(ctx, func(tx Tx) error {
		v, found, err := clientAt(ctx, tx, string(id), Client{})
		if err != nil {
			return err
		}
		if !found {
			return ErrNotFound
		}
		v.SecurityEpoch, v.Revision = rand.Text(), rand.Text()
		if err := put(ctx, tx, "client/"+string(id), v); err != nil {
			return err
		}
		return l.emit(ctx, tx, EventClientGrantsRevoked, string(id), l.now())
	})
}

func (l Ledger) RevokeGrants(ctx context.Context, q GrantQuery, reason string) (RevocationPage, error) {
	var out RevocationPage
	q.Issuer = l.Issuer
	err := l.Store.Update(ctx, func(tx Tx) error {
		out = RevocationPage{}
		page, err := tx.Grants(ctx, q)
		if err != nil {
			return err
		}
		now := l.now()
		for _, g := range page.Grants {
			if !q.Match(g) {
				return ErrConflict
			}
			if !g.RevokedAt.IsZero() || !now.Before(g.Deadline()) {
				continue
			}
			if err := tx.RevokeGrant(ctx, GrantRevocation{GrantID: g.ID, At: now, Reason: reason}); err != nil {
				return err
			}
			if err := l.emit(ctx, tx, EventGrantRevoked, string(g.ID), now); err != nil {
				return err
			}
			out.Revoked++
		}
		out.Next = page.Next
		return nil
	})
	if err != nil {
		return RevocationPage{}, err
	}
	return out, nil
}

type RevocationPage struct {
	Revoked int
	Next    string
}
