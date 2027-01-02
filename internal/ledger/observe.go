package ledger

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/apus-run/authxly/internal/check"
	"github.com/apus-run/authxly/model"
	"github.com/apus-run/authxly/store"
)

// Observer is called synchronously outside transactions. Implementations must
// be fast and safe for concurrent use. Panics do not change protocol results.
type Observer func(context.Context, model.Observation)

func (o Observer) Record(ctx context.Context, v model.Observation) {
	if o == nil {
		return
	}
	defer func() { _ = recover() }()
	o(ctx, v)
}

func outcome(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, model.ErrCommitUnknown):
		return "commit_unknown"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, model.ErrConflict):
		return "conflict"
	case errors.Is(err, model.ErrNotFound):
		return "not_found"
	case model.IsDenied(err):
		return "denied"
	default:
		return "error"
	}
}

// LogObserver maps observations to structured records. A nil logger disables it.
func LogObserver(log *slog.Logger) Observer {
	return logObserver(log, slog.LevelInfo)
}

func logObserver(log *slog.Logger, level slog.Level) Observer {
	if log == nil {
		return nil
	}
	return func(ctx context.Context, v model.Observation) {
		log.LogAttrs(ctx, level, "authxly", slog.String("operation", v.Operation), slog.String("endpoint", string(v.Endpoint)), slog.String("outcome", v.Outcome), slog.Int("status", v.Status), slog.Int("count", v.Count), slog.Int("attempts", v.Attempts), slog.Duration("duration", v.Duration))
	}
}

type observedStore struct {
	store.Store
	observe Observer
}

// Only the built-in observation layer preserves the identity of a store.
// Never unwrap arbitrary decorators, including namespaces and encryption.
func unobserved(s store.Store) store.Store {
	for {
		o, ok := s.(*observedStore)
		if !ok {
			return s
		}
		s = o.Store
	}
}

// Store observes the final outcome outside the retry loop. Adding or removing
// this wrapper does not change local directory selection.
func (o Observer) Store(s store.Store) store.Store {
	if check.Nil(s) {
		return nil
	}
	if o == nil {
		return s
	}
	return &observedStore{s, o}
}

func (s *observedStore) View(ctx context.Context, fn func(store.Reader) error) error {
	start := time.Now()
	err := s.Store.View(ctx, fn)
	s.observe.Record(ctx, model.Observation{Operation: "store.view", Outcome: outcome(err), Count: 1, Duration: time.Since(start)})
	return err
}

type observedTx struct {
	store.Tx
	enqueued, claimed, acked, released int
}

// Keep the original Tx.AppendEvent dispatch (including custom hooks).
// The outbox helper marks an actual enqueue only after checking recording.
type eventEnqueued struct{}

func (t *observedTx) AppendEvent(ctx context.Context, e model.Event) error {
	if ctx == nil {
		return model.ErrInvalid
	}
	recorded, ok := ctx.Value(eventEnqueued{}).(*bool)
	if !ok {
		recorded = new(bool)
		ctx = context.WithValue(ctx, eventEnqueued{}, recorded)
	}
	err := t.Tx.AppendEvent(ctx, e)
	if err == nil && *recorded {
		t.enqueued++
	}
	return err
}

func (t *observedTx) Enqueue(ctx context.Context, q string, at time.Time, item []byte) error {
	err := t.Tx.Enqueue(ctx, q, at, item)
	if err == nil {
		t.enqueued++
	}
	return err
}

func (t *observedTx) Claim(ctx context.Context, c store.Claim) ([]store.Job, error) {
	jobs, err := t.Tx.Claim(ctx, c)
	if err == nil {
		t.claimed += len(jobs)
	}
	return jobs, err
}

func (t *observedTx) Ack(ctx context.Context, j store.Job, at time.Time) error {
	err := t.Tx.Ack(ctx, j, at)
	if err == nil {
		t.acked++
	}
	return err
}

func (t *observedTx) Release(ctx context.Context, j store.Job, at time.Time) error {
	err := t.Tx.Release(ctx, j, at)
	if err == nil {
		t.released++
	}
	return err
}

func (s *observedStore) Update(ctx context.Context, fn func(store.Tx) error) error {
	if fn == nil {
		return model.ErrInvalid
	}
	start := time.Now()
	var last *observedTx
	attempts := 0
	err := s.Store.Update(ctx, func(tx store.Tx) error {
		attempts++
		last = &observedTx{Tx: tx}
		return fn(last)
	})
	s.observe.Record(ctx, model.Observation{Operation: "store.update", Outcome: outcome(err), Count: 1, Attempts: attempts, Duration: time.Since(start)})
	if err == nil && last != nil {
		for _, op := range []struct {
			name string
			n    int
		}{
			{"queue.enqueue", last.enqueued}, {"queue.claim", last.claimed}, {"queue.ack", last.acked}, {"queue.release", last.released},
		} {
			if op.n > 0 {
				s.observe.Record(ctx, model.Observation{Operation: op.name, Outcome: "ok", Count: op.n})
			}
		}
	}
	return err
}

func (s *observedStore) DeleteExpired(ctx context.Context, before time.Time, limit int) (int, error) {
	start := time.Now()
	n, err := s.Store.DeleteExpired(ctx, before, limit)
	s.observe.Record(ctx, model.Observation{Operation: "store.delete_expired", Outcome: outcome(err), Count: n, Duration: time.Since(start)})
	return n, err
}
