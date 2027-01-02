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

// The private SQL and memory drivers opt out of repeated scans/commits.
// Keep this hint optional so existing backends retain the same method set.
func singleExpiryBatch(b Backend) bool {
	switch v := b.(type) {
	case scoped:
		return singleExpiryBatch(v.Backend)
	case protectedStore:
		return singleExpiryBatch(v.store)
	case interface{ SingleExpiryBatch() bool }:
		return v.SingleExpiryBatch()
	}
	return false
}

// Each Due selection, recheck and cleanup of its indexes commits atomically.
func sweep(ctx context.Context, s Backend, before time.Time, limit int) (int, error) {
	if ctx == nil || limit < 1 || limit > 1000 || !validTime(before) {
		return 0, ax.ErrInvalid
	}
	// Bound the read set (including grant index neighbours) validated on
	// each Redis read. A rescheduled key consumes budget but isn't removed.
	batchSize := 20
	if singleExpiryBatch(s) {
		batchSize = limit
	}
	ns := namespaceOf(s)
	total := 0
	for limit > 0 {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		size := min(limit, batchSize)
		var scanned, removed int
		err := s.Update(ctx, "", func(t Tx) error {
			keys, err := t.Due(ctx, before, size)
			if err != nil {
				return err
			}
			scanned = len(keys)
			removed, err = deleteDue(ctx, t, ns, before, keys)
			return err
		})
		if err != nil {
			// An unknown commit contributes no confirmed count. Never replay it.
			return total, err
		}
		total += removed
		if scanned < size {
			break
		}
		limit -= scanned
	}
	return total, nil
}

func deleteDue(ctx context.Context, t Tx, ns string, before time.Time, keys []string) (int, error) {
	n := 0
	for _, k := range keys {
		if id, ok := strings.CutPrefix(k, "grant/"); ok {
			g, err := (records{t, ns}).Grant(ctx, ax.GrantID(id))
			if err != nil {
				return 0, err
			}
			if g.Deadline().After(before) {
				if err := t.Expire(ctx, k, g.Deadline()); err != nil {
					return 0, err
				}
				continue
			}
			if err := unlinkGrant(ctx, t, ns, g); err != nil {
				return 0, err
			}
		}
		if err := t.Delete(ctx, k); err != nil {
			return 0, err
		}
		n++
	}
	return n, nil
}
