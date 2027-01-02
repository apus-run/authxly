package authxly

import (
	"context"
	"io"
	"net/http"
)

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
