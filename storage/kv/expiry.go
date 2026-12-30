package kv

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	ax "github.com/apus-run/authxly"
)

// A persistent min-heap orders deadlines across all record kinds. Queue
// mutations use the writer's transaction, including on a retry.
const heapSize = "expiry/size"

func node(i uint64) string { return "expiry/node/" + strconv.FormatUint(i, 10) }

func enqueue(c context.Context, t Tx, kind, key string, at time.Time) error {
	return schedule(c, t, kind+"/"+key, at)
}

func schedule(c context.Context, t Tx, key string, at time.Time) error {
	var size uint64
	if _, err := load(c, t, heapSize, &size); err != nil {
		return err
	}
	i := size + 1
	for i > 1 {
		parent, err := lookup[due](c, t, node(i/2))
		if err != nil {
			return err
		}
		if !at.Before(parent.At) {
			break
		}
		if err = put(c, t, node(i), parent); err != nil {
			return err
		}
		i /= 2
	}
	if err := put(c, t, node(i), due{key, at}); err != nil {
		return err
	}
	return put(c, t, heapSize, size+1)
}

func popDue(c context.Context, t Tx, n uint64) error {
	if n > 1 {
		last, err := lookup[due](c, t, node(n))
		if err != nil {
			return err
		}
		i := uint64(1)
		for i*2 < n {
			j := 2 * i
			child, e := lookup[due](c, t, node(j))
			if e != nil {
				return e
			}
			if j+1 < n {
				right, e := lookup[due](c, t, node(j+1))
				if e != nil {
					return e
				}
				if right.At.Before(child.At) {
					j++
					child = right
				}
			}
			if !child.At.Before(last.At) {
				break
			}
			if err := put(c, t, node(i), child); err != nil {
				return err
			}
			i = j
		}
		if err := put(c, t, node(i), last); err != nil {
			return err
		}
	}
	if err := t.Delete(c, node(n)); err != nil {
		return err
	}
	return put(c, t, heapSize, n-1)
}

type due struct {
	Key string
	At  time.Time
}

func deadlineKey(key string) string { return "expiry/state/" + key }

func sweep(ctx context.Context, s Backend, before time.Time, limit int) (int, error) {
	if limit < 1 || limit > 1000 || before.IsZero() {
		return 0, ax.ErrInvalid
	}
	removed := 0
	err := s.Update(ctx, func(t Tx) error {
		removed = 0
		var size uint64
		if _, err := load(ctx, t, heapSize, &size); err != nil {
			return err
		}
		for i := 0; i < limit && size > 0; i++ {
			d, err := lookup[due](ctx, t, node(1))
			if err != nil {
				return err
			}
			if d.At.After(before) {
				break
			}
			if err := popDue(ctx, t, size); err != nil {
				return err
			}
			size--
			ok, err := expireRecord(ctx, t, d)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			removed++
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return removed, nil
}

// Recheck the current deadline. Activation, replacement or a reschedule
// may have made this heap entry stale.
func expireRecord(ctx context.Context, t Tx, d due) (bool, error) {
	r := records{t}
	kind, id, _ := strings.Cut(d.Key, "/")
	var until time.Time
	var err error
	var g ax.Grant
	switch kind {
	case "grant":
		g, err = r.Grant(ctx, ax.GrantID(id))
		until = g.Deadline()
	case "interaction":
		var v ax.Interaction
		v, err = r.Interaction(ctx, ax.InteractionID(id))
		until = v.ExpiresAt
	case "token":
		var v ax.Token
		v, err = r.Token(ctx, ax.Digest(id))
		until = v.RetainUntil
	default:
		until, err = lookup[time.Time](ctx, t, deadlineKey(d.Key))
	}
	if errors.Is(err, ax.ErrNotFound) {
		return false, nil
	}
	if err != nil || !until.Equal(d.At) {
		return false, err
	}
	if kind == "grant" {
		if err := unlinkGrant(ctx, t, g); err != nil {
			return false, err
		}
	} else if !reserved(d.Key) {
		if err := t.Delete(ctx, deadlineKey(d.Key)); err != nil {
			return false, err
		}
		if _, err := t.Get(ctx, d.Key); errors.Is(err, ax.ErrNotFound) {
			return false, nil
		} else if err != nil {
			return false, err
		}
	}
	return true, t.Delete(ctx, d.Key)
}
