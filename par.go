package authxly

import (
	"context"
	"time"
)

// PARRequestURIPrefix is the standard RFC 9126 §2.2 request_uri URN prefix.
const PARRequestURIPrefix = "urn:ietf:params:oauth:request_uri:"

const (
	defaultPARTTL = 60 * time.Second
	maxPARTTL     = 10 * time.Minute
)

// PARConfig enables RFC 9126 Pushed Authorization Requests when non-nil on
// Dependencies. When nil, the /par endpoint is disabled and omitted from
// discovery metadata.
type PARConfig struct {
	// TTL is the short lifetime of a pushed authorization request_uri
	// (default 60s, capped at 10m).
	TTL time.Duration
	// RequirePAR rejects direct GET /authorize requests without a valid PAR
	// request_uri and advertises require_pushed_authorization_requests=true
	// in discovery metadata.
	RequirePAR bool
}

// Lifetime returns the effective PAR request_uri lifetime, defaulting to 60s
// and capped at 10m.
func (c *PARConfig) Lifetime() time.Duration {
	if c == nil || c.TTL <= 0 {
		return defaultPARTTL
	}
	if c.TTL > maxPARTTL {
		return maxPARTTL
	}
	return c.TTL
}

type parRecord struct {
	ClientID string
	Query    string
	Expires  time.Time
}

// PushAuthRequest atomically stores a pre-validated RFC 9126 authorization
// request query keyed by the SHA-256 hash of its request_uri.
func (l Ledger) PushAuthRequest(c context.Context, uriHash, clientID, query string, ttl time.Duration) (time.Time, error) {
	if uriHash == "" || clientID == "" || query == "" || ttl <= 0 || ttl > maxPARTTL {
		return time.Time{}, ErrDenied
	}
	var exp time.Time
	err := Update(c, l.Store, func(t Tx) error {
		now := l.now()
		var v ClientView
		found, e := load(c, t.Get, "client/"+clientID, &v)
		if e != nil {
			return e
		}
		if found && !v.Enabled {
			return ErrDenied
		}
		exp = now.Add(ttl)
		if e = create(c, t, "par/"+uriHash, parRecord{
			ClientID: clientID,
			Query:    query,
			Expires:  exp,
		}); e != nil {
			return e
		}
		if e = enqueue(c, t, "par", uriHash, exp); e != nil {
			return e
		}
		return l.emit(c, t, EventPARCreated, uriHash, now)
	})
	if err != nil {
		return time.Time{}, err
	}
	return exp, nil
}

// ConsumeAuthRequest atomically verifies client ownership and A26 exact
// expiration, then consumes (deletes) the pushed authorization request so the
// request_uri is strictly single-use (RFC 9126 §2.2 / §4).
func (l Ledger) ConsumeAuthRequest(c context.Context, uriHash, clientID string) (string, bool, error) {
	if uriHash == "" || clientID == "" {
		return "", false, nil
	}
	var query string
	var ok bool
	err := Update(c, l.Store, func(t Tx) error {
		now := l.now()
		var rec parRecord
		found, e := load(c, t.Get, "par/"+uriHash, &rec)
		if e != nil || !found {
			return e
		}
		if !now.Before(rec.Expires) {
			_ = t.Delete(c, "par/"+uriHash)
			return nil
		}
		if rec.ClientID != clientID {
			return nil
		}
		if e = t.Delete(c, "par/"+uriHash); e != nil {
			return e
		}
		query = rec.Query
		ok = true
		return nil
	})
	if err != nil {
		return "", false, err
	}
	return query, ok, nil
}
