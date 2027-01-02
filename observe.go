package authxly

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/apus-run/authxly/internal/ledger"
)

// Observer receives bounded observations outside protocol transactions.
type Observer func(context.Context, Observation)

func LogObserver(log *slog.Logger) Observer { return Observer(ledger.LogObserver(log)) }
func (o Observer) Store(s Store) Store      { return ledger.Observer(o).Store(s) }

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
			ledger.Observer(o).Record(r.Context(), Observation{Operation: "http", Endpoint: name, Outcome: result, Status: rec.status, Duration: time.Since(start), Count: 1})
		}()
		next.ServeHTTP(rec, r)
		completed = true
	})
}
