package ledger

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/apus-run/authxly/model"
	"github.com/apus-run/authxly/store"
)

// Get reads one key and discards the result if the snapshot fails.
func Get(ctx context.Context, s store.Store, key string) ([]byte, error) {
	if ctx == nil || s == nil {
		return nil, model.ErrInvalid
	}
	var value []byte
	var readErr error
	err := s.View(ctx, func(r store.Reader) error {
		value, readErr = r.State().Get(ctx, key)
		// Absence is a snapshot result. Do not report it if the backend
		// subsequently rejects the snapshot.
		if errors.Is(readErr, model.ErrNotFound) {
			return nil
		}
		return readErr
	})
	if err != nil {
		return nil, err
	}
	if readErr != nil {
		return nil, readErr
	}
	return value, nil
}

func fingerprint(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

// UpdateOnce records a receipt in the same transaction as the consumer's
// mutation. The key must identify exactly one immutable operation in this
// namespace. The callback can run more than once, but its changes commit
// only once. It must only modify the supplied Tx, never an external service.
func UpdateOnce(c context.Context, s store.Store, id string, fn func(store.Tx) error) error {
	if c == nil || s == nil || id == "" || fn == nil {
		return model.ErrInvalid
	}
	key := "receipt/" + fingerprint(id)
	e := s.Update(c, func(t store.Tx) error {
		if b, e := t.State().Get(c, key); !errors.Is(e, model.ErrNotFound) {
			if e == nil && (len(b) != 1 || b[0] != 1) {
				return errors.New("authxly: invalid receipt")
			}
			return e
		}
		if seen, e := archived(c, t, "receipt", id, nil); e != nil || seen {
			return e
		}
		if e := fn(t); e != nil {
			return e
		}
		return t.StateTx().Set(c, key, []byte{1})
	})
	if errors.Is(e, model.ErrCommitUnknown) {
		// Only a positive receipt on the authoritative store resolves ambiguity.
		if b, readErr := Get(c, s, key); readErr == nil && len(b) == 1 && b[0] == 1 {
			return nil
		}
	}
	return e
}

func load(c context.Context, r store.Reader, key string, out any) (bool, error) {
	data, err := r.State().Get(c, key)
	if errors.Is(err, model.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return false, err
	}
	return true, nil
}

func put(c context.Context, t store.Tx, key string, v any) error {
	data, e := json.Marshal(v)
	if e != nil {
		return e
	}
	return t.StateTx().Set(c, key, data)
}

func create(c context.Context, t store.Tx, key string, v any) error {
	_, err := t.State().Get(c, key)
	if err == nil {
		return model.ErrDuplicate
	}
	if !errors.Is(err, model.ErrNotFound) {
		return err
	}
	return put(c, t, key, v)
}

func enqueue(ctx context.Context, t store.Tx, kind, id string, at time.Time) error {
	return t.StateTx().Expire(ctx, kind+"/"+id, at)
}
