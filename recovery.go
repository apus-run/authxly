package authxly

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"
)

const (
	workEvents  = "work/event/"
	workLogouts = "work/end/"
)

type workItem struct {
	Event    Event
	Ref      string
	Owner    string
	Until    time.Time
	Attempts int       `json:",omitempty"`
	RetryAt  time.Time `json:",omitzero"`
	FailedAt time.Time `json:",omitzero"`
}

func pushWork(c context.Context, t Tx, prefix string, w workItem) error {
	var n uint64
	if _, e := load(c, t, prefix+"tail", &n); e != nil {
		return e
	}
	if e := create(c, t, prefix+strconv.FormatUint(n, 10), w); e != nil {
		return e
	}
	return put(c, t, prefix+"tail", n+1)
}

func (l Ledger) emit(c context.Context, t Tx, kind, ref string, at time.Time) error {
	evt := Event{
		ID:         rand.Text(),
		Issuer:     l.Issuer,
		Kind:       kind,
		Reference:  ref,
		OccurredAt: at.UTC(),
	}
	return pushWork(c, t, workEvents, workItem{Event: evt})
}

// DeliverEvents drains up to limit persisted outbox events in FIFO order using
// l.Issuer for legacy events without an issuer. Never relabel another issuer's event.
func (l Ledger) DeliverEvents(c context.Context, limit int, deliver Deliver) (int, error) {
	if limit < 1 || limit > 1000 {
		return 0, errors.New("deliver limit must be 1..1000")
	}
	if deliver == nil {
		return 0, ErrDenied
	}
	return l.drainWork(c, workEvents, limit, &batch{}, func(ctx context.Context, w workItem) error { return deliver(ctx, w.Event) })
}

// OutboxOldest reports the timestamp at the live queue head. With managed
// retries, the head may be newer than a deferred event at the tail.
func (l Ledger) OutboxOldest(c context.Context) (time.Time, bool, error) {
	var ts time.Time
	var found bool
	err := l.Store.View(c, func(r Reader) error {
		var seq uint64
		if _, e := load(c, r, workEvents+"head", &seq); e != nil {
			return e
		}
		var w workItem
		ok, e := load(c, r, workEvents+strconv.FormatUint(seq, 10), &w)
		if e != nil || !ok {
			return e
		}
		ts = w.Event.OccurredAt
		found = true
		return nil
	})
	if err != nil {
		return time.Time{}, false, err
	}
	return ts, found, nil
}

// Committed checks whether a stateful protocol record already committed when a
// prior transaction ended with an unknown outcome. Supported kinds:
// "grant", "token", "revoke_session", "logout_pending", "service_token",
// "refresh_token", "refresh_family".
func (l Ledger) Committed(c context.Context, kind, ref string) (bool, error) {
	if ref == "" {
		return false, ErrDenied
	}
	var key string
	switch kind {
	case "grant":
		key = "g/" + ref
	case "token":
		key = "t/" + ref
	case "revoke_session":
		key = "f/" + ref
	case "logout_pending":
		key = "logout_pending/" + ref
	case "service_token":
		key = "st/" + ref
	case "refresh_token":
		key = "rt/" + ref
	case "refresh_family":
		key = "rf/" + ref
	default:
		return false, ErrDenied
	}
	_, err := Get(c, l.Store, key)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// RetryLogouts discovers and retries pending session ends after a restart.
// Failed items are moved to the tail so one failing session does not block others.
func (l Ledger) RetryLogouts(c context.Context, limit int, end EndSession) (int, error) {
	if end == nil {
		return 0, ErrDenied
	}
	return l.drainWork(c, workLogouts, limit, &batch{}, func(ctx context.Context, w workItem) error {
		return l.RetryLogout(ctx, w.Ref, end)
	})
}

// drainWork limits the scan to the original tail. A failed or deferred
// item may move to the tail, but cannot be visited twice in the same pass.
func (l Ledger) drainWork(c context.Context, prefix string, limit int, b *batch, run func(context.Context, workItem) error) (int, error) {
	if limit < 1 || limit > 1000 {
		return 0, ErrDenied
	}
	var end uint64
	for i := 0; i < limit; i++ {
		if err := context.Cause(c); err != nil {
			return b.delivered, err
		}
		owner := rand.Text()
		var w workItem
		var head, tail uint64
		var moved bool
		err := l.Store.Update(c, func(t Tx) error {
			w, moved = workItem{}, false
			var err error
			head, tail, err = bounds(c, t, prefix)
			if err != nil || head == tail || i > 0 && head >= end {
				return err
			}
			key := prefix + strconv.FormatUint(head, 10)
			ok, err := load(c, t, key, &w)
			if err != nil {
				return err
			}
			if !ok {
				return errors.New("authxly: queue gap")
			}
			if prefix == workEvents {
				if w.Event.ID == "" || w.Event.Kind == "" {
					return ErrInvalid
				}
				if w.Event.Issuer == "" {
					w.Event.Issuer = l.Issuer
				}
				if l.Issuer != "" && w.Event.Issuer != l.Issuer {
					return ErrConflict
				}
			} else if w.Ref == "" {
				return ErrInvalid
			}
			now := l.now()
			if now.Before(w.Until) {
				return nil
			}
			if now.Before(w.RetryAt) {
				if b.policy == nil || head+1 == tail {
					return nil
				}
				if err := pushWork(c, t, prefix, w); err != nil {
					return err
				}
				moved = true
				return advance(c, t, prefix, head)
			}
			w.Owner = owner
			w.Until = now.Add(30 * time.Second)
			return put(c, t, key, w)
		})
		if err != nil {
			return b.delivered, err
		}
		if i == 0 {
			end = tail
		}
		if moved {
			continue
		}
		if w.Owner != owner {
			break
		}
		ctx, cancel := context.WithTimeout(c, 25*time.Second)
		failure := run(ctx, w)
		cancel()
		// Never count candidates before the acknowledgement has committed.
		dead := false
		err = l.Store.Update(c, func(t Tx) error {
			dead = false
			key := prefix + strconv.FormatUint(head, 10)
			var item workItem
			ok, err := load(c, t, key, &item)
			if err != nil {
				return err
			}
			if !ok || item.Owner != owner {
				return ErrConflict
			}
			if failure != nil {
				item.Owner, item.Until = "", time.Time{}
				if prefix == workEvents && b.policy == nil {
					return put(c, t, key, item)
				}
				dst := prefix
				if b.policy != nil {
					item.Attempts++
					item.FailedAt = l.now()
					dead = item.Attempts >= b.policy.MaxAttempts
					if dead {
						dst = workDead
						item.RetryAt = time.Time{}
					} else {
						item.RetryAt = item.FailedAt.Add(b.policy.delay(item.Attempts))
					}
				}
				if err := pushWork(c, t, dst, item); err != nil {
					return err
				}
			}
			return advance(c, t, prefix, head)
		})
		if err != nil {
			return b.delivered, errors.Join(failure, err)
		}
		if failure == nil {
			b.delivered++
			continue
		}
		if b.policy == nil {
			return b.delivered, failure
		}
		if dead {
			b.dead++
		} else {
			b.retried++
		}
		b.failures = append(b.failures, failure)
	}
	return b.delivered, nil
}

// Checkpoint advances a quiesced namespace. Pin next independently of backups.
// Never auto-initialize on startup. Use a fresh random identifier per cut.
func Checkpoint(c context.Context, s Store, previous, next string) error {
	if s == nil || next == "" || next == previous {
		return ErrDenied
	}
	return s.Update(c, func(t Tx) error {
		v, e := t.Get(c, "checkpoint")
		if errors.Is(e, ErrNotFound) {
			if previous != "" {
				return ErrConflict
			}
		} else if e != nil {
			return e
		} else if previous == "" || string(v) != previous {
			return ErrConflict
		}
		if e = create(c, t, "checkpoint/"+fingerprint(next), true); e != nil {
			return e
		}
		return t.Set(c, "checkpoint", []byte(next))
	})
}

// Ready checks an externally supplied checkpoint. A mismatch never repairs itself.
func Ready(c context.Context, s Store, expected string) error {
	if s == nil || expected == "" {
		return ErrDenied
	}
	v, e := Get(c, s, "checkpoint")
	if e != nil {
		return e
	}
	if string(v) != expected {
		return ErrConflict
	}
	return nil
}

// ReadyCheck performs a read-only readiness check against store and any additional
// host checks (such as signing key availability) without creating grants.
// For deployment checkpoint gating, use Ready(ctx, store, expected).
func ReadyCheck(c context.Context, store Store, checks ...func(context.Context) error) error {
	if err := c.Err(); err != nil {
		return err
	}
	if store == nil {
		return errors.New("authxly: store unavailable")
	}
	if _, err := Get(c, store, "__ready__"); err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	for _, fn := range checks {
		if fn == nil {
			continue
		}
		if err := fn(c); err != nil {
			return err
		}
	}
	return nil
}

// ReadyHandler serves a sanitized HTTP readiness probe returning 200 when ReadyCheck
// succeeds and 503 without leaking internal error strings otherwise.
func ReadyHandler(store Store, checks ...func(context.Context) error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if err := ReadyCheck(r.Context(), store, checks...); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"status":"unavailable"}`)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"status":"ok"}`)
	})
}

// Backfill imports one known legacy row offline, before enabling new writers.
// Inventory must exclude already indexed data and use internal record IDs.
func (l Ledger) Backfill(c context.Context, kind, id string) error {
	if id == "" {
		return ErrDenied
	}
	return UpdateOnce(c, l.Store, "migration/v1/"+kind+"/"+id, func(t Tx) error {
		switch kind {
		case "logout":
			var blockedVal bool
			ok, e := load(c, t, "f/"+id, &blockedVal)
			if e != nil {
				return e
			}
			if !ok || !blockedVal {
				return ErrDenied
			}
			var legacyLogout bool
			okLegacy, e := load(c, t, "logout/"+id, &legacyLogout)
			if e != nil {
				return e
			}
			_, errPend := t.Get(c, "logout_pending/"+id)
			if errPend != nil && !errors.Is(errPend, ErrNotFound) {
				return errPend
			}
			if !(okLegacy && legacyLogout) && errPend != nil {
				return ErrDenied
			}
			return pushWork(c, t, workLogouts, workItem{Ref: id})
		case "p", "g", "t", "l", "lc", "i", "st", "rt", "rf", "c":
			var v struct {
				At, Expires time.Time
				Used        bool
			}
			ok, e := load(c, t, kind+"/"+id, &v)
			if e != nil {
				return e
			}
			if !ok {
				return ErrNotFound
			}
			at := v.Expires
			if kind == "p" || kind == "l" || kind == "lc" {
				if v.At.IsZero() {
					return ErrDenied
				}
				at = v.At.Add(interactionTTL)
			}
			if at.IsZero() {
				return ErrDenied
			}
			if kind == "g" && v.Used {
				at = at.Add(10 * time.Minute)
			}
			return enqueue(c, t, kind, id, at)
		}
		return ErrDenied
	})
}

// archived checks or appends exact 32-byte SHA-256 digests in sharded buckets
// ("archive/<kind>/<2-byte-hex>"). No probabilistic matches.
func archived(c context.Context, r Reader, kind, id string, write Tx) (bool, error) {
	hash := sha256.Sum256([]byte(id))
	key := "archive/" + kind + "/" + hex.EncodeToString(hash[:2])
	b, e := r.Get(c, key)
	if e != nil && !errors.Is(e, ErrNotFound) {
		return false, e
	}
	if len(b)%32 != 0 {
		return false, ErrDenied
	}
	for i := 0; i < len(b); i += 32 {
		if bytes.Equal(b[i:i+32], hash[:]) {
			return true, nil
		}
	}
	if write != nil {
		return false, write.Set(c, key, append(b, hash[:]...))
	}
	return false, nil
}

// Reclaim compacts live rows after the host's retention deadline while preserving
// exact replay/revocation protection in sharded digest buckets.
// Upgrade every reader before starting compaction.
func (l Ledger) Reclaim(c context.Context, kind, id string, after time.Time) error {
	if id == "" || after.IsZero() || l.now().Before(after) || (kind != "receipt" && kind != "f") {
		return ErrDenied
	}
	return l.Store.Update(c, func(t Tx) error {
		key := "f/" + id
		if kind == "receipt" {
			key = "receipt/" + fingerprint(id)
		} else {
			for _, pendKey := range []string{"logout/" + id, "logout_pending/" + id} {
				if _, e := t.Get(c, pendKey); !errors.Is(e, ErrNotFound) {
					if e != nil {
						return e
					}
					return ErrDenied
				}
			}
		}
		b, e := t.Get(c, key)
		if errors.Is(e, ErrNotFound) {
			return nil
		}
		if e != nil {
			return e
		}
		if kind == "receipt" && !bytes.Equal(b, []byte{1}) || kind == "f" && string(b) != "true" {
			return ErrDenied
		}
		if _, e = archived(c, t, kind, id, t); e != nil {
			return e
		}
		return t.Delete(c, key)
	})
}
