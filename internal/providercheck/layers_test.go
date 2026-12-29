package providercheck_test

import (
	"github.com/apus-run/authxly"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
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

// Each layer only overrides one method. The outer layer adds a host-only method.
type tokenLayer struct {
	authxly.Provider
	trace *trace
	label string
}

func (l tokenLayer) Token(w http.ResponseWriter, r *http.Request) {
	l.trace.add(l.label)
	defer l.trace.add("/" + l.label)
	l.Provider.Token(w, r)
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

type profileLayer struct {
	authxly.Provider
	trace *trace
}

func (l profileLayer) UserInfo(w http.ResponseWriter, r *http.Request) {
	l.trace.add("U")
	l.Provider.UserInfo(w, r)
}
func (t *trace) layers() []authxly.Decorator {
	return []authxly.Decorator{
		func(n authxly.Provider) authxly.Provider { return tokenLayer{n, t, "A"} },
		func(n authxly.Provider) authxly.Provider { return profileLayer{n, t} },
		func(n authxly.Provider) authxly.Provider { g := gate{n, t}; g.Pause(); return g },
		func(n authxly.Provider) authxly.Provider { return tokenLayer{n, t, "B"} },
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
