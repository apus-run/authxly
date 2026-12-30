package kv

import (
	"context"
	"strings"
	"time"

	ax "github.com/apus-run/authxly"
)

// All backends share the signed nanosecond range. Reject rather than
// wrap times outside that range into an earlier retention deadline.
func validTime(at time.Time) bool {
	n := at.UnixNano()
	return n != -1<<63 && time.Unix(0, n).Equal(at)
}

func enqueue(ctx context.Context, t Tx, kind, key string, at time.Time) error {
	if !validTime(at) {
		return ax.ErrInvalid
	}
	return t.Expire(ctx, kind+"/"+key, at)
}

// Due and the associated record deletion share a transaction. There is
// one replaceable deadline per key, so reschedules leave no stale heap nodes.
func sweep(ctx context.Context, s Backend, before time.Time, limit int) (int, error) {
	if ctx == nil || limit < 1 || limit > 1000 || !validTime(before) {
		return 0, ax.ErrInvalid
	}
	n := 0
	err := s.Update(ctx, "", func(t Tx) error {
		n = 0
		keys, err := t.Due(ctx, before, limit)
		if err != nil {
			return err
		}
		for _, k := range keys {
			if id, ok := strings.CutPrefix(k, "grant/"); ok {
				g, err := (records{t}).Grant(ctx, ax.GrantID(id))
				if err != nil {
					return err
				}
				if g.Deadline().After(before) {
					if err := t.Expire(ctx, k, g.Deadline()); err != nil {
						return err
					}
					continue
				}
				if err := unlinkGrant(ctx, t, g); err != nil {
					return err
				}
			}
			if err := t.Delete(ctx, k); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}
