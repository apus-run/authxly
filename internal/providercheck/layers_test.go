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

type gate struct {
	authxly.Provider
	trace *trace
}

func (g gate) Pause() { g.trace.reject.Store(true) }
func (g gate) Token(w http.ResponseWriter, r *http.Request) {
	if g.trace.reject.Swap(false) {
		g.trace.add("!")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"temporarily_unavailable"}`))
		return
	}
	g.Provider.Token(w, r)
}

func (t *trace) layers() []authxly.Decorator {
	token := func(label string) authxly.Middleware {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				t.add(label)
				defer t.add("/" + label)
				next.ServeHTTP(w, r)
			})
		}
	}
	outer := authxly.EndpointMiddleware{
		Token: token("A"),
		UserInfo: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				t.add("U")
				next.ServeHTTP(w, r)
			})
		},
	}
	inner := authxly.EndpointMiddleware{Token: token("B")}
	return []authxly.Decorator{
		outer.Decorate,
		func(n authxly.Provider) authxly.Provider { g := gate{n, t}; g.Pause(); return g },
		inner.Decorate,
	}
}

// Deliberately narrow each half before composing the two wrappers.
type oauthPart struct {
	authxly.OAuth2Provider
	t *trace
}

func (p oauthPart) Authorize(w http.ResponseWriter, r *http.Request) {
	p.t.add("A")
	p.OAuth2Provider.Authorize(w, r)
}
func (p oauthPart) Token(w http.ResponseWriter, r *http.Request) {
	p.t.add("T")
	p.OAuth2Provider.Token(w, r)
}

type oidcPart struct {
	authxly.OIDCProvider
	t *trace
}

func (p oidcPart) Discovery(w http.ResponseWriter, r *http.Request) {
	p.t.add("D")
	p.OIDCProvider.Discovery(w, r)
}
func (p oidcPart) JWKS(w http.ResponseWriter, r *http.Request) {
	p.t.add("K")
	p.OIDCProvider.JWKS(w, r)
}
func (p oidcPart) UserInfo(w http.ResponseWriter, r *http.Request) {
	p.t.add("U")
	p.OIDCProvider.UserInfo(w, r)
}
func (t *trace) compose(p authxly.Provider) authxly.Provider {
	return struct {
		authxly.OAuth2Provider
		authxly.OIDCProvider
	}{oauthPart{p, t}, oidcPart{p, t}}
}
