package ledger

import (
	"context"
	"time"

	"github.com/apus-run/authxly/model"
	"github.com/apus-run/authxly/store"
)

type parRecord struct {
	ClientID       model.ClientID
	ClientRevision string
	Query          string
	Expires        time.Time
}

// PushAuthRequest atomically stores a pre-validated RFC 9126 authorization
// request query keyed by the SHA-256 hash of its request_uri.
func (l Ledger) PushAuthRequest(c context.Context, uriHash string, client model.Client, query string, ttl time.Duration) (time.Time, error) {
	if uriHash == "" || query == "" || ttl <= 0 || ttl > model.MaxPARTTL {
		return time.Time{}, model.ErrDenied
	}
	var exp time.Time
	err := l.updateClient(c, client, model.GrantTypeAuthorizationCode, func(t store.Tx, v model.Client) error {
		now := l.now()
		var e error
		exp = now.Add(ttl)
		if e = create(c, t, "par/"+uriHash, parRecord{
			ClientID: v.ID, ClientRevision: v.Revision,
			Query:   query,
			Expires: exp,
		}); e != nil {
			return e
		}
		if e = enqueue(c, t, "par", uriHash, exp); e != nil {
			return e
		}
		return l.emit(c, t, model.EventPARCreated, uriHash, now)
	})
	if err != nil {
		return time.Time{}, err
	}
	return exp, nil
}

// ConsumeAuthRequest atomically verifies client ownership and A26 exact
// expiration, then consumes (deletes) the pushed authorization request so the
// request_uri is strictly single-use (RFC 9126 §2.2 / §4).
func (l Ledger) ConsumeAuthRequest(c context.Context, uriHash string, client model.Client) (string, bool, error) {
	clientID := client.ID
	if uriHash == "" || clientID == "" {
		return "", false, nil
	}
	var query string
	err := l.updateClient(c, client, model.GrantTypeAuthorizationCode, func(t store.Tx, v model.Client) error {
		now := l.now()
		query = ""
		var rec parRecord
		found, e := load(c, t, "par/"+uriHash, &rec)
		if e != nil || !found {
			return e
		}
		if !now.Before(rec.Expires) {
			return t.StateTx().Delete(c, "par/"+uriHash)
		}
		if rec.ClientID != clientID {
			return nil
		}
		if rec.ClientRevision != v.Revision {
			return nil
		}
		if e = t.StateTx().Delete(c, "par/"+uriHash); e != nil {
			return e
		}
		query = rec.Query
		return nil
	})
	if model.IsDenied(err) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return query, query != "", nil
}
