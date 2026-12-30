package authxly

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/apus-run/authxly/internal/check"
)

// Observation uses bounded labels only. It never contains request paths,
// client or subject IDs, storage keys, event payloads, or error strings.
type Observation struct {
	Operation string
	Endpoint  Endpoint
	Outcome   string
	Status    int
	Count     int
	Duration  time.Duration
}

// Observer is called synchronously outside transactions. Implementations must
// be fast and safe for concurrent use. Panics do not change protocol results.
type Observer func(context.Context, Observation)

func (o Observer) record(ctx context.Context, v Observation) {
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
	case errors.Is(err, ErrCommitUnknown):
		return "commit_unknown"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, ErrConflict):
		return "conflict"
	case errors.Is(err, ErrNotFound):
		return "not_found"
	case IsDenied(err):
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
	return func(ctx context.Context, v Observation) {
		log.LogAttrs(ctx, level, "authxly", slog.String("operation", v.Operation), slog.String("endpoint", string(v.Endpoint)), slog.String("outcome", v.Outcome), slog.Int("status", v.Status), slog.Int("count", v.Count), slog.Duration("duration", v.Duration))
	}
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 && (code >= 200 || code == 101) {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}
func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// Middleware observes a named endpoint. Use it as the outermost layer to
// include responses produced by other middleware.
func (o Observer) Middleware(name Endpoint, next http.Handler) http.Handler {
	if o == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusWriter{ResponseWriter: w}
		completed := false
		defer func() {
			result := "ok"
			switch {
			case !completed:
				result = "panic"
			case rec.status >= 500:
				result = "error"
			case rec.status >= 400:
				result = "rejected"
			case rec.status == 0:
				rec.status = http.StatusOK
			}
			o.record(r.Context(), Observation{Operation: "http", Endpoint: name, Outcome: result, Status: rec.status, Duration: time.Since(start), Count: 1})
		}()
		next.ServeHTTP(rec, r)
		completed = true
	})
}

type observedStore struct {
	Store
	observe Observer
}

// Only the built-in observation layer preserves the identity of a store.
// Never unwrap arbitrary decorators, including namespaces and encryption.
func unobserved(s Store) Store {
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
func (o Observer) Store(s Store) Store {
	if check.Nil(s) {
		return nil
	}
	if o == nil {
		return s
	}
	return &observedStore{s, o}
}
func (s *observedStore) View(ctx context.Context, fn func(Reader) error) error {
	start := time.Now()
	err := s.Store.View(ctx, fn)
	s.observe.record(ctx, Observation{Operation: "store.view", Outcome: outcome(err), Count: 1, Duration: time.Since(start)})
	return err
}
func (s *observedStore) Update(ctx context.Context, fn func(Tx) error) error {
	start := time.Now()
	err := s.Store.Update(ctx, fn)
	s.observe.record(ctx, Observation{Operation: "store.update", Outcome: outcome(err), Count: 1, Duration: time.Since(start)})
	return err
}

func (s *observedStore) DeleteExpired(ctx context.Context, before time.Time, limit int) (int, error) {
	start := time.Now()
	n, err := s.Store.DeleteExpired(ctx, before, limit)
	s.observe.record(ctx, Observation{Operation: "store.delete_expired", Outcome: outcome(err), Count: n, Duration: time.Since(start)})
	return n, err
}
