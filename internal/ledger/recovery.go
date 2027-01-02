package ledger

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/apus-run/authxly/internal/check"

	"github.com/apus-run/authxly/model"
	"github.com/apus-run/authxly/store"
)

const (
	workEvents        = "events"
	workLogouts       = "sessions"
	workNotifications = "notifications"
)

type workItem struct {
	// Embed the existing notification fields at the top level so queued
	// LogoutJob records are readable across upgrades and rollbacks.
	*model.LogoutJob
	Event    model.Event `json:",omitzero"`
	Ref      string      `json:",omitempty"`
	Attempts int         `json:",omitempty"`
	RetryAt  time.Time   `json:",omitzero"`
	FailedAt time.Time   `json:",omitzero"`
}

func pushWork(c context.Context, t store.Tx, prefix string, w workItem) error {
	raw, err := json.Marshal(w)
	if err != nil {
		return err
	}
	return t.Enqueue(c, prefix, w.RetryAt, raw)
}

func (l Ledger) decodeJob(j store.Job) (workItem, error) {
	var w workItem
	if err := json.Unmarshal(j.Item, &w); err != nil {
		return w, err
	}
	switch j.Queue {
	case workEvents, workDead:
		if w.Event.ID == "" || w.Event.Kind == "" {
			return w, model.ErrInvalid
		}
		if w.Event.Issuer == "" && j.Queue == workEvents {
			w.Event.Issuer = l.Issuer
		}
		if l.Issuer != "" && w.Event.Issuer != l.Issuer {
			return w, model.ErrConflict
		}
	case workNotifications:
		if w.LogoutJob == nil || w.EventID == "" {
			return w, model.ErrInvalid
		}
	case workLogouts:
		if w.Ref == "" {
			return w, model.ErrInvalid
		}
	default:
		return w, model.ErrInvalid
	}
	return w, nil
}

// AppendEvent implements Tx.AppendEvent for stores using the built-in outbox.
// It writes through the supplied transaction so workers see committed events only.
func AppendEvent(c context.Context, t store.Tx, e model.Event) error {
	if e.ID == "" || e.Kind == "" || e.OccurredAt.IsZero() {
		return model.ErrInvalid
	}
	var enabled bool
	if found, err := load(c, t, recordingKey, &enabled); err != nil || found && !enabled {
		return err
	}
	if err := pushWork(c, t, workEvents, workItem{Event: e}); err != nil {
		return err
	}
	if recorded, ok := c.Value(eventEnqueued{}).(*bool); ok {
		*recorded = true
	}
	return nil
}

func (l Ledger) emit(c context.Context, t store.Tx, kind, ref string, at time.Time) error {
	evt := model.Event{
		ID:         rand.Text(),
		Issuer:     l.Issuer,
		Kind:       kind,
		Reference:  ref,
		OccurredAt: at.UTC(),
	}
	return t.AppendEvent(c, evt)
}

// DeliverEvents drains up to limit persisted outbox events in FIFO order using
// l.Issuer for legacy events without an issuer. Never relabel another issuer's event.
func (l Ledger) DeliverEvents(c context.Context, limit int, deliver model.Deliver) (int, error) {
	if deliver == nil {
		return 0, model.ErrInvalid
	}
	return l.drainWork(c, workEvents, limit, &batch{}, func(ctx context.Context, w workItem) deliveryResult {
		return deliveryResult{failure: deliver(ctx, w.Event)}
	})
}

// OutboxOldest reports the timestamp at the live queue head. With managed
// retries, the head may be newer than a deferred event at the tail.
func (l Ledger) OutboxOldest(c context.Context) (time.Time, bool, error) {
	var ts time.Time
	var found bool
	err := l.Store.View(c, func(r store.Reader) error {
		jobs, err := r.Jobs(c, store.QueueQuery{Queue: workEvents, Limit: 1})
		if err != nil || len(jobs) == 0 {
			return err
		}
		w, err := l.decodeJob(jobs[0])
		if err != nil {
			return err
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
// "grant", "code", "token", "revoke_session", "logout_pending", "service_token",
// "refresh_token", "refresh_family".
func (l Ledger) Committed(c context.Context, kind, ref string) (bool, error) {
	if ref == "" {
		return false, model.ErrDenied
	}
	var found bool
	err := l.Store.View(c, func(r store.Reader) error {
		var err error
		switch kind {
		case "grant":
			_, err = r.Grant(c, model.GrantID(ref))
		case "refresh_family":
			_, err = r.GrantByFamily(c, model.FamilyID(ref))
		case "token", "service_token", "refresh_token", "code":
			var v model.Token
			v, err = r.Token(c, model.Digest(ref))
			if err == nil {
				want := map[string]model.TokenKind{"token": model.KindAccess, "service_token": model.KindService, "refresh_token": model.KindRefresh, "code": model.KindCode}
				found = v.Kind == want[kind]
				return nil
			}
		case "revoke_session":
			_, err = r.State().Get(c, "f/"+ref)
		case "logout_pending":
			_, err = r.State().Get(c, "logout_pending/"+ref)
		default:
			return model.ErrDenied
		}
		if errors.Is(err, model.ErrNotFound) {
			return nil
		}
		found = err == nil
		return err
	})
	return found && err == nil, err
}

// RetryLogouts discovers and retries pending session ends after a restart.
// Failed items are moved to the tail so one failing session does not block others.
func (l Ledger) RetryLogouts(c context.Context, limit int, end model.EndSession) (int, error) {
	if end == nil {
		return 0, model.ErrInvalid
	}
	return l.endBatch(c, limit, &batch{}, end)
}

func (l Ledger) endBatch(c context.Context, limit int, b *batch, end model.EndSession) (int, error) {
	return l.drainWork(c, workLogouts, limit, b, func(ctx context.Context, w workItem) deliveryResult {
		return l.retryLogout(ctx, w.Ref, end)
	})
}

// Store calls around EndSession can fail independently of the callback.
type deliveryResult struct {
	failure    error
	storage    error
	noCallback bool
}

// Claim just before delivery, so a slow callback cannot consume the
// lease budget of other items in its batch. The initial size bounds work.
func (l Ledger) drainWork(c context.Context, prefix string, limit int, b *batch, run func(context.Context, workItem) deliveryResult) (int, error) {
	if limit < 1 || limit > 1000 {
		return 0, model.ErrInvalid
	}
	var budget int
	if err := l.Store.View(c, func(r store.Reader) error {
		n, e := r.QueueSize(c, prefix)
		budget = int(min(n, uint64(limit)))
		return e
	}); err != nil {
		return 0, err
	}
	for i := 0; i < budget; i++ {
		if err := context.Cause(c); err != nil {
			return b.delivered, err
		}
		var w workItem
		var jobs []store.Job
		err := l.Store.Update(c, func(t store.Tx) error {
			jobs = nil
			var err error
			jobs, err = t.Claim(c, store.Claim{Queue: prefix, Now: l.now(), Lease: 30 * time.Second, Limit: 1, Ordered: prefix == workEvents && b.policy == nil})
			if err != nil || len(jobs) == 0 {
				return err
			}
			w, err = l.decodeJob(jobs[0])
			return err
		})
		if err != nil {
			return b.delivered, err
		}
		if len(jobs) == 0 {
			break
		}
		ctx, cancel := context.WithTimeout(c, 25*time.Second)
		result := run(ctx, w)
		cancel()
		failure := result.failure
		if result.storage != nil {
			if b.schedule != nil {
				// Leave the lease for recovery. No callback result was committed.
				return b.delivered, result.storage
			}
			// RunOnce and manual drains retain their existing retry behavior.
			failure = result.storage
		}
		skipped := prefix == workNotifications && errors.Is(failure, model.ErrNoLogoutTarget)
		if skipped {
			failure = nil
		}
		dead, err := l.ackWork(c, jobs[0], w, b.policy, failure, skipped)
		if err != nil {
			return b.delivered, errors.Join(failure, err)
		}
		// Count only committed outcomes, including after a storage retry.
		switch {
		case skipped:
			b.skipped++
		case failure == nil:
			b.delivered++
		case b.policy == nil && prefix != workNotifications:
			return b.delivered, failure
		default:
			if dead {
				b.dead++
			} else {
				b.retried++
			}
			b.failures = append(b.failures, failure)
		}
		if b.schedule != nil && !skipped && !result.noCallback {
			b.schedule.confirmed(failure != nil)
			if b.schedule.probing() {
				break
			}
		}
	}
	return b.delivered, nil
}

// ackWork confirms ownership, updates retry state and appends any
// notification event atomically. Only outbox delivery has a dead-letter limit.
func (l Ledger) ackWork(ctx context.Context, job store.Job, original workItem, policy *model.RetryPolicy, failure error, skipped bool) (bool, error) {
	prefix := job.Queue
	dead := false
	err := l.Store.Update(ctx, func(t store.Tx) error {
		dead = false
		item := original
		if failure != nil && prefix == workEvents && policy == nil {
			return t.Release(ctx, job, l.now())
		}
		if err := t.Ack(ctx, job, l.now()); err != nil {
			return err
		}
		if prefix == workNotifications && !skipped {
			if item.LogoutJob == nil {
				return model.ErrInvalid
			}
			kind := model.EventBackChannelLogoutSent
			if failure != nil {
				kind = model.EventBackChannelLogoutFailed
			}
			if err := l.emit(ctx, t, kind, item.EventID, l.now()); err != nil {
				return err
			}
		}
		if failure != nil {
			dst := prefix
			if policy != nil {
				item.Attempts++
				item.FailedAt = l.now()
				dead = prefix == workEvents && item.Attempts >= policy.MaxAttempts
				if dead {
					dst = workDead
					item.RetryAt = time.Time{}
				} else {
					item.RetryAt = item.FailedAt.Add(retryDelay(*policy, item.Attempts))
				}
			}
			if err := pushWork(ctx, t, dst, item); err != nil {
				return err
			}
		}
		return nil
	})
	return dead, err
}

// Checkpoint advances a quiesced namespace. Pin next independently of backups.
// Never auto-initialize on startup. Use a fresh random identifier per cut.
func Checkpoint(c context.Context, s store.Store, previous, next string) error {
	if check.Nil(s) || next == "" || next == previous {
		return model.ErrInvalid
	}
	return s.Update(c, func(t store.Tx) error {
		v, e := t.State().Get(c, "checkpoint")
		if errors.Is(e, model.ErrNotFound) {
			if previous != "" {
				return model.ErrConflict
			}
		} else if e != nil {
			return e
		} else if previous == "" || string(v) != previous {
			return model.ErrConflict
		}
		if e = create(c, t, "checkpoint/"+fingerprint(next), true); e != nil {
			return e
		}
		return t.StateTx().Set(c, "checkpoint", []byte(next))
	})
}

// Ready checks an externally supplied checkpoint. A mismatch never repairs itself.
func Ready(c context.Context, s store.Store, expected string) error {
	if check.Nil(s) || expected == "" {
		return model.ErrInvalid
	}
	v, e := Get(c, s, "checkpoint")
	if e != nil {
		return e
	}
	if string(v) != expected {
		return model.ErrConflict
	}
	return nil
}

// ReadyCheck performs a read-only readiness check against store and any additional
// host checks (such as signing key availability) without creating grants.
// For deployment checkpoint gating, use Ready(ctx, store, expected).
func ReadyCheck(c context.Context, store store.Store, checks ...func(context.Context) error) error {
	if err := c.Err(); err != nil {
		return err
	}
	if check.Nil(store) {
		return model.ErrInvalid
	}
	if _, err := Get(c, store, "__ready__"); err != nil && !errors.Is(err, model.ErrNotFound) {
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

// Backfill imports one known legacy row offline, before enabling new writers.
// Inventory must exclude already indexed data and use internal record IDs.
func (l Ledger) Backfill(c context.Context, kind, id string) error {
	if id == "" {
		return model.ErrDenied
	}
	return UpdateOnce(c, l.Store, "migration/v1/"+kind+"/"+id, func(t store.Tx) error {
		switch kind {
		case "sp":
			var sp sessionParticipants
			found, err := load(c, t, "sp/"+id, &sp)
			if err != nil {
				return err
			}
			if !found {
				return model.ErrNotFound
			}
			if !sp.Expires.IsZero() {
				return nil
			}
			sp.Expires, err = participantDeadline(c, t, id, l.now())
			if err != nil {
				return err
			}
			if err := put(c, t, "sp/"+id, sp); err != nil {
				return err
			}
			return enqueue(c, t, "sp", id, sp.Expires)
		case "logout":
			var blockedVal bool
			ok, e := load(c, t, "f/"+id, &blockedVal)
			if e != nil {
				return e
			}
			if !ok || !blockedVal {
				return model.ErrDenied
			}
			var legacyLogout bool
			okLegacy, e := load(c, t, "logout/"+id, &legacyLogout)
			if e != nil {
				return e
			}
			_, errPend := t.State().Get(c, "logout_pending/"+id)
			if errPend != nil && !errors.Is(errPend, model.ErrNotFound) {
				return errPend
			}
			if !(okLegacy && legacyLogout) && errPend != nil {
				return model.ErrDenied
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
				return model.ErrNotFound
			}
			at := v.Expires
			if kind == "p" || kind == "l" || kind == "lc" {
				if v.At.IsZero() {
					return model.ErrDenied
				}
				at = v.At.Add(model.InteractionTTL)
			}
			if at.IsZero() {
				return model.ErrDenied
			}
			if kind == "g" && v.Used {
				at = at.Add(10 * time.Minute)
			}
			return enqueue(c, t, kind, id, at)
		}
		return model.ErrDenied
	})
}

// archived checks or appends exact 32-byte SHA-256 digests in sharded buckets
// ("archive/<kind>/<2-byte-hex>"). No probabilistic matches.
func archived(c context.Context, r store.Reader, kind, id string, write store.Tx) (bool, error) {
	hash := sha256.Sum256([]byte(id))
	key := "archive/" + kind + "/" + hex.EncodeToString(hash[:2])
	b, e := r.State().Get(c, key)
	if e != nil && !errors.Is(e, model.ErrNotFound) {
		return false, e
	}
	if len(b)%32 != 0 {
		return false, model.ErrDenied
	}
	for i := 0; i < len(b); i += 32 {
		if bytes.Equal(b[i:i+32], hash[:]) {
			return true, nil
		}
	}
	if write != nil {
		return false, write.StateTx().Set(c, key, append(b, hash[:]...))
	}
	return false, nil
}

// Reclaim compacts live rows after the host's retention deadline while preserving
// exact replay/revocation protection in sharded digest buckets.
// Upgrade every reader before starting compaction.
func (l Ledger) Reclaim(c context.Context, kind, id string, after time.Time) error {
	if id == "" || after.IsZero() || l.now().Before(after) || (kind != "receipt" && kind != "f") {
		return model.ErrDenied
	}
	return l.Store.Update(c, func(t store.Tx) error {
		key := "f/" + id
		if kind == "receipt" {
			key = "receipt/" + fingerprint(id)
		} else {
			for _, pendKey := range []string{"logout/" + id, "logout_pending/" + id} {
				if _, e := t.State().Get(c, pendKey); !errors.Is(e, model.ErrNotFound) {
					if e != nil {
						return e
					}
					return model.ErrDenied
				}
			}
		}
		b, e := t.State().Get(c, key)
		if errors.Is(e, model.ErrNotFound) {
			return nil
		}
		if e != nil {
			return e
		}
		if kind == "receipt" && !bytes.Equal(b, []byte{1}) || kind == "f" && string(b) != "true" {
			return model.ErrDenied
		}
		if _, e = archived(c, t, kind, id, t); e != nil {
			return e
		}
		return t.StateTx().Delete(c, key)
	})
}
