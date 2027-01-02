package providercheck_test

import (
	"net/http"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/apus-run/authxly"
)

type trace struct {
	mu     sync.Mutex
	events string
	reject atomic.Bool
}

func (t *trace) add(s string) { t.mu.Lock(); defer t.mu.Unlock(); t.events += s }
func (t *trace) want(tb *testing.T, expected string) {
	tb.Helper()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.events != expected {
		tb.Fatalf("events %q, want %q", t.events, expected)
	}
}

func (t *trace) layers() []authxly.EndpointMiddleware {
	t.reject.Store(true)
	token := func(label string) authxly.EndpointMiddleware {
		return func(e authxly.Endpoint, next http.Handler) http.Handler {
			if e == authxly.EndpointUserInfo && label == "A" {
				return t.compose(e, next)
			}
			if e != authxly.EndpointToken {
				return next
			}
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				t.add(label)
				defer t.add("/" + label)
				next.ServeHTTP(w, r)
			})
		}
	}
	gate := func(e authxly.Endpoint, next http.Handler) http.Handler {
		if e != authxly.EndpointToken {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if t.reject.Swap(false) {
				t.add("!")
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(503)
				_, _ = w.Write([]byte(`{"error":"temporarily_unavailable"}`))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
	return []authxly.EndpointMiddleware{token("A"), gate, token("B")}
}

func (t *trace) compose(e authxly.Endpoint, next http.Handler) http.Handler {
	label := map[authxly.Endpoint]string{
		authxly.EndpointAuthorize: "A", authxly.EndpointToken: "T", authxly.EndpointUserInfo: "U",
		authxly.EndpointDiscovery: "D", authxly.EndpointJWKS: "K",
	}[e]
	if label == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.add(label); next.ServeHTTP(w, r) })
}
