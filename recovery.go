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
	Event Event
	Ref   string
	Owner string
	Until time.Time
}

func pushWork(c context.Context, t Tx, prefix string, w workItem) error {
	var n uint64
	if _, e := load(c, t.Get, prefix+"tail", &n); e != nil {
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

// DrainEvents delivers persisted outbox events in FIFO order per namespace
// using a lease-protected queue. Supply the issuer bound to this store.
// Delivery is at least once; consumers must deduplicate by Event.ID.
func (l Ledger) DrainEvents(c context.Context, issuer string, limit int, deliver Deliver) (int, error) {
	if issuer == "" || deliver == nil {
		return 0, ErrDenied
	}
	return l.drainWork(c, workEvents, limit, func(ctx context.Context, w workItem) error {
		w.Event.Issuer = issuer
		return deliver(ctx, w.Event)
	})
}

// DeliverEvents drains up to limit persisted outbox events in FIFO order using
// l.Issuer. Prefer DrainEvents when passing the issuer explicitly.
func (l Ledger) DeliverEvents(c context.Context, limit int, deliver Deliver) (int, error) {
	if limit < 1 || limit > 1000 {
		return 0, errors.New("deliver limit must be 1..1000")
	}
	if deliver == nil {
		return 0, ErrDenied
	}
	return l.drainWork(c, workEvents, limit, func(ctx context.Context, w workItem) error {
		if w.Event.Issuer == "" {
			w.Event.Issuer = l.Issuer
		}
		return deliver(ctx, w.Event)
	})
}

// OutboxOldest returns the timestamp of the oldest undelivered outbox event,
// if any, for lag monitoring.
func (l Ledger) OutboxOldest(c context.Context) (time.Time, bool, error) {
	var ts time.Time
	var found bool
	err := view(c, l.Store, func(get func(context.Context, string) ([]byte, error)) error {
		var seq uint64
		if _, e := load(c, get, workEvents+"head", &seq); e != nil {
			return e
		}
		var w workItem
		ok, e := load(c, get, workEvents+strconv.FormatUint(seq, 10), &w)
		if e != nil || !ok {
			return e
		}
		ts = w.Event.OccurredAt
		found = true
		return nil
	})
	return ts, found, err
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
	_, err := l.Store.Get(c, key)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// RetryLogout completes one pending host session termination for ref, preserving
// the revocation barrier f/<ref>. It is a no-op if the session is no longer pending.
func (l Ledger) RetryLogout(c context.Context, ref string, end EndSession) error {
	if ref == "" || end == nil {
		return ErrDenied
	}
	var pending bool
	err := view(c, l.Store, func(get func(context.Context, string) ([]byte, error)) error {
		if _, e := get(c, "logout/"+ref); e == nil {
			pending = true
			return nil
		} else if !errors.Is(e, ErrNotFound) {
			return e
		}
		if _, e := get(c, "logout_pending/"+ref); e == nil {
			pending = true
			return nil
		} else if !errors.Is(e, ErrNotFound) {
			return e
		}
		return nil
	})
	if err != nil || !pending {
		return err
	}
	if err := end(c, ref); err != nil {
		return err
	}
	return Update(c, l.Store, func(t Tx) error {
		if e := t.Delete(c, "logout/"+ref); e != nil {
			return e
		}
		if e := t.Delete(c, "logout_pending/"+ref); e != nil {
			return e
		}
		now := l.now()
		if e := put(c, t, "e/logout/"+ref+"/ended", now); e != nil {
			return e
		}
		return l.emit(c, t, EventSessionEnded, ref, now)
	})
}

// RetryLogouts discovers and retries pending session ends after a restart.
// Failed items are moved to the tail so one failing session does not block others.
func (l Ledger) RetryLogouts(c context.Context, limit int, end EndSession) (int, error) {
	if end == nil {
		return 0, ErrDenied
	}
	return l.drainWork(c, workLogouts, limit, func(ctx context.Context, w workItem) error {
		return l.RetryLogout(ctx, w.Ref, end)
	})
}

// drainWork claims one durable head item under a 30s lease, executes run outside
// the transaction with a 25s timeout, and commits the acknowledgement only if
// the lease owner still matches.
func (l Ledger) drainWork(c context.Context, prefix string, limit int, run func(context.Context, workItem) error) (int, error) {
	if limit < 1 || limit > 1000 {
		return 0, ErrDenied
	}
	for n := 0; n < limit; n++ {
		var w workItem
		var head uint64
		var key string
		owner := rand.Text()
		e := Update(c, l.Store, func(t Tx) error {
			if _, e := load(c, t.Get, prefix+"head", &head); e != nil {
				return e
			}
			key = prefix + strconv.FormatUint(head, 10)
			ok, e := load(c, t.Get, key, &w)
			if e != nil {
				return e
			}
			if !ok {
				var tail uint64
				if _, e := load(c, t.Get, prefix+"tail", &tail); e != nil {
					return e
				}
				if head != tail {
					return errors.New("authxly: queue gap")
				}
				return nil
			}
			if prefix == workEvents && (w.Event.ID == "" || w.Event.Kind == "") || prefix == workLogouts && w.Ref == "" {
				return errors.New("authxly: invalid work item")
			}
			now := l.now()
			if now.Before(w.Until) {
				return nil
			}
			w.Owner = owner
			w.Until = now.Add(30 * time.Second)
			return put(c, t, key, w)
		})
		if e != nil || w.Owner != owner {
			return n, e
		}
		ctx, cancel := context.WithTimeout(c, 25*time.Second)
		failure := run(ctx, w)
		cancel()
		e = Update(c, l.Store, func(t Tx) error {
			var claimed workItem
			ok, e := load(c, t.Get, key, &claimed)
			if e != nil {
				return e
			}
			if !ok || claimed.Owner != owner {
				return ErrConflict
			}
			if failure != nil {
				claimed.Owner = ""
				claimed.Until = time.Time{}
				if prefix == workEvents {
					return put(c, t, key, claimed)
				}
				if e = pushWork(c, t, prefix, claimed); e != nil {
					return e
				}
			}
			if e = t.Delete(c, key); e != nil {
				return e
			}
			return put(c, t, prefix+"head", head+1)
		})
		if e != nil || failure != nil {
			return n, errors.Join(failure, e)
		}
	}
	return limit, nil
}

// Checkpoint advances a quiesced namespace. Pin next independently of backups.
// Never auto-initialize on startup. Use a fresh random identifier per cut.
func Checkpoint(c context.Context, s Store, previous, next string) error {
	if s == nil || next == "" || next == previous {
		return ErrDenied
	}
	return Update(c, s, func(t Tx) error {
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
	v, e := s.Get(c, "checkpoint")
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
	if _, err := store.Get(c, "__ready__"); err != nil && !errors.Is(err, ErrNotFound) {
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
			ok, e := load(c, t.Get, "f/"+id, &blockedVal)
			if e != nil {
				return e
			}
			if !ok || !blockedVal {
				return ErrDenied
			}
			var legacyLogout bool
			okLegacy, e := load(c, t.Get, "logout/"+id, &legacyLogout)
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
			ok, e := load(c, t.Get, kind+"/"+id, &v)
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
				at = v.At.Add(10 * time.Minute)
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

type getter func(context.Context, string) ([]byte, error)

// archived checks or appends exact 32-byte SHA-256 digests in sharded buckets
// ("archive/<kind>/<2-byte-hex>"). No probabilistic matches.
func archived(c context.Context, get getter, kind, id string, write Tx) (bool, error) {
	hash := sha256.Sum256([]byte(id))
	key := "archive/" + kind + "/" + hex.EncodeToString(hash[:2])
	b, e := get(c, key)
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
	return Update(c, l.Store, func(t Tx) error {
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
		if _, e = archived(c, t.Get, kind, id, t); e != nil {
			return e
		}
		return t.Delete(c, key)
	})
}
