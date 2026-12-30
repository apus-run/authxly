package authxly_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	ax "github.com/apus-run/authxly"
)

func TestComposition(t *testing.T) {
	var order string
	layer := func(name string) ax.Middleware {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				order += name
				next.ServeHTTP(w, r)
				order += "/" + name
			})
		}
	}
	ax.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { order += "H" }), layer("A"), layer("B")).
		ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	if order != "ABH/B/A" {
		t.Fatal(order)
	}
	calls := 0
	p := ax.PolicyFunc(func(ctx context.Context, a ax.Access) (bool, error) { calls++; return true, nil })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a := ax.Access{Subject: "x", ClientID: "a", Audience: "b", Scopes: []string{"r"}}
	if !errors.Is(ax.Check(ctx, p, a), context.Canceled) || calls != 0 {
		t.Fatal("cancel")
	}
	if ax.Check(context.Background(), p, a) != nil || calls != 1 {
		t.Fatal("double check")
	}
}

func TestStatusStopsEvaluation(t *testing.T) {
	called := 0
	policy := ax.PolicyFunc(func(context.Context, ax.Access) (bool, error) { called++; return true, nil })
	a := ax.Access{Subject: "x", ClientID: "web", Audience: "api", Scopes: []string{"read"}}
	ctx := context.Background()
	down := errors.New("unavailable")
	for _, tc := range []struct {
		ok        bool
		err, want error
	}{{false, nil, ax.ErrDenied}, {true, down, down}, {true, nil, nil}} {
		s := ax.StatusFunc(func(context.Context, string, string) (bool, error) { return tc.ok, tc.err })
		if err := ax.Check(ctx, ax.WithSession(policy, s, "session"), a); !errors.Is(err, tc.want) {
			t.Fatal(err)
		}
	}
	if called != 1 {
		t.Fatal("policy evaluated on failed status")
	}
}

func TestBoundary(t *testing.T) {
	ctx := context.Background()
	a := ax.Access{Subject: "u", ClientID: "rp", Audience: "api", Scopes: []string{"read"}}
	p := ax.PolicyFunc(func(_ context.Context, b ax.Access) (bool, error) { b.Scopes[0] = "admin"; return true, nil })
	if ax.Check(ctx, p, a) != nil || a.Scopes[0] != "read" {
		t.Fatal("scope alias")
	}
	for _, bad := range []ax.Policy{ax.PolicyFunc(nil), ax.WithSession(p, ax.StatusFunc(nil), "ref")} {
		if !errors.Is(ax.Check(ctx, bad, a), ax.ErrDenied) {
			t.Fatal("nil function")
		}
	}
	if _, e := ax.CurrentFunc(nil).Current(nil); !errors.Is(e, ax.ErrDenied) {
		t.Fatal("nil current")
	}
	for _, s := range []string{"", "two scopes", "a\tb", "a\\b", "a\"b"} {
		a.Scopes = []string{s}
		if ax.Check(ctx, p, a) == nil {
			t.Fatal("scope")
		}
	}
}

func TestCancelledDuringStatus(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := ax.WithSession(
		ax.PolicyFunc(func(context.Context, ax.Access) (bool, error) {
			t.Fatal("policy after cancellation")
			return false, nil
		}),
		ax.StatusFunc(func(context.Context, string, string) (bool, error) { cancel(); return true, nil }),
		"sid",
	)
	if !errors.Is(ax.Check(ctx, p, ax.Access{Subject: "alice", ClientID: "app", Audience: "api", Scopes: []string{"read"}}), context.Canceled) {
		t.Fatal("cancel lost")
	}
}

func TestUserClaimsScopeGating(t *testing.T) {
	verified := true
	deps := ax.Dependencies{
		Profile: func(context.Context, string) (string, error) {
			t.Fatal("Profile should not be called when ReadProfile is set")
			return "", nil
		},
		ReadProfile: func(_ context.Context, sub, clientID string, scopes []string) (ax.Profile, error) {
			if sub != "alice" || clientID != "web" {
				t.Fatalf("unexpected args: sub=%q client=%q", sub, clientID)
			}
			// Mutate input slice to verify defensive copy.
			scopes[0] = "mutated"
			return ax.Profile{
				Name:          "Alice",
				Email:         "alice@example.org",
				EmailVerified: &verified,
			}, nil
		},
	}

	// Only openid -> no optional claims released and ReadProfile not called.
	p, err := deps.UserClaims(t.Context(), "alice", "web", []string{"openid"})
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "" || p.Email != "" || p.EmailVerified != nil {
		t.Fatalf("unexpected claims for openid only: %+v", p)
	}

	// openid + profile -> Name only, Email & EmailVerified stripped.
	in := []string{"openid", "profile"}
	p, err = deps.UserClaims(t.Context(), "alice", "web", in)
	if err != nil {
		t.Fatal(err)
	}
	if in[0] != "openid" {
		t.Fatal("input scopes slice was mutated")
	}
	if p.Name != "Alice" || p.Email != "" || p.EmailVerified != nil {
		t.Fatalf("unexpected claims for profile: %+v", p)
	}

	// openid + email -> Email + EmailVerified only, Name stripped.
	p, err = deps.UserClaims(t.Context(), "alice", "web", []string{"openid", "email"})
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "" || p.Email != "alice@example.org" || p.EmailVerified == nil || !*p.EmailVerified {
		t.Fatalf("unexpected claims for email: %+v", p)
	}

	// openid + profile + email -> all three.
	p, err = deps.UserClaims(t.Context(), "alice", "web", []string{"openid", "profile", "email"})
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "Alice" || p.Email != "alice@example.org" || p.EmailVerified == nil || !*p.EmailVerified {
		t.Fatalf("unexpected claims for profile+email: %+v", p)
	}
}

func TestUserClaimsFallbackAndErrors(t *testing.T) {
	// Legacy ProfileFunc fallback when ReadProfile is nil.
	legacy := ax.Dependencies{
		Profile: func(_ context.Context, sub string) (string, error) {
			return "Legacy " + sub, nil
		},
	}
	p, err := legacy.UserClaims(t.Context(), "alice", "web", []string{"openid", "profile", "email"})
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "Legacy alice" || p.Email != "" || p.EmailVerified != nil {
		t.Fatalf("unexpected legacy profile: %+v", p)
	}

	// Error propagation (A11).
	boom := errors.New("directory unavailable")
	failing := ax.Dependencies{
		ReadProfile: func(context.Context, string, string, []string) (ax.Profile, error) {
			return ax.Profile{}, boom
		},
	}
	if _, err := failing.UserClaims(t.Context(), "alice", "web", []string{"openid", "profile"}); !errors.Is(err, boom) {
		t.Fatalf("expected boom error, got %v", err)
	}

	// Cancelled context fails fast.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := legacy.UserClaims(ctx, "alice", "web", []string{"openid", "profile"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

type custom struct {
	ax.Provider
	status int
}

func (c custom) Authorize(w http.ResponseWriter, r *http.Request) { w.WriteHeader(c.status) }

func TestCustomProvider(t *testing.T) {
	routes := ax.Routes{Authorize: "/authorize", Token: "/token", UserInfo: "/userinfo"}
	var base http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(202) })
	bare, err := routes.Decorate(base)
	if err != nil {
		t.Fatal(err)
	}
	makeChain := func(code int) http.Handler {
		h, e := routes.Decorate(base, func(n ax.Provider) ax.Provider { return custom{n, code} })
		if e != nil {
			t.Fatal(e)
		}
		return h
	}
	a, b := makeChain(403), makeChain(503)
	for _, tc := range []struct {
		h    http.Handler
		p    string
		want int
	}{
		{a, "/authorize?x=1", 403}, {b, "/authorize", 503}, {a, "/authorize", 403}, {base, "/authorize", 202}, {bare, "/authorize", 202},
		{a, "/token", 202}, {a, "/userinfo", 202}, {a, "/authorize/callback", 202}, {a, "/.well-known/openid-configuration", 202},
	} {
		w := httptest.NewRecorder()
		tc.h.ServeHTTP(w, httptest.NewRequest("GET", tc.p, nil))
		if w.Code != tc.want {
			t.Errorf("%s: got %d want %d", tc.p, w.Code, tc.want)
		}
	}
}

func TestRejectConfiguration(t *testing.T) {
	valid := ax.Routes{Authorize: "/a", Token: "/t", UserInfo: "/u"}
	pass := func(n ax.Provider) ax.Provider { return n }
	base := http.NotFoundHandler()
	for _, bad := range []string{"", "/", "/a", "/u", "relative", "/x/../t", "/t?param", "/t/", "/t/{id}"} {
		r := valid
		r.Token = bad
		if h, err := r.Decorate(base, pass); err == nil || h != nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, e := valid.Decorate(nil, pass); e == nil {
		t.Fatal("nil provider")
	}
	if _, e := valid.Decorate(base, nil); e == nil {
		t.Fatal("nil decorator")
	}
	if _, e := valid.Decorate(base, func(ax.Provider) ax.Provider { return nil }); e == nil {
		t.Fatal("nil endpoints")
	}
}

// Promoted ServeHTTP on an embedded router cannot dispatch to this override.
type dual struct {
	ax.Provider
	http.Handler
}

func (dual) JWKS(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(418) }

func TestBoundProvider(t *testing.T) {
	r := ax.Routes{Authorize: "/a", Token: "/t", UserInfo: "/u", JWKS: "/keys"}
	base := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(202) })
	p, e := r.Bind(base)
	if e != nil {
		t.Fatal(e)
	}
	h, e := r.Decorate(dual{p, base})
	if e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		h    http.Handler
		path string
		want int
	}{
		{h, "/keys", 418}, {h, "/t", 202}, {h, "/callback", 202}, {http.HandlerFunc(p.JWKS), "/t", 404},
	} {
		w := httptest.NewRecorder()
		tc.h.ServeHTTP(w, httptest.NewRequest("GET", tc.path, nil))
		if w.Code != tc.want {
			t.Errorf("%s: got %d want %d", tc.path, w.Code, tc.want)
		}
	}
	r.JWKS = "/u"
	if _, e = r.Bind(base); e == nil {
		t.Fatal("duplicate JWKS")
	}
	if _, e = r.Handler(nil, nil); e == nil {
		t.Fatal("nil provider")
	}
}

func TestAssemblyFailures(t *testing.T) {
	r := ax.Routes{Authorize: "/authorize", Token: "/token", UserInfo: "/userinfo"}
	h := http.NotFoundHandler()
	p, e := r.Bind(h)
	if e != nil {
		t.Fatal(e)
	}
	var missing *custom
	var handler http.HandlerFunc
	if _, e = r.Bind(handler); e == nil {
		t.Fatal("nil handler func")
	}
	if _, e = r.Handler(missing, nil); e == nil {
		t.Fatal("typed nil provider")
	}
	if _, e = r.Handler(p, handler); e == nil {
		t.Fatal("typed nil fallback")
	}
	if _, e = r.Handler(p, nil, func(ax.Provider) ax.Provider { return missing }); e == nil || !strings.Contains(e.Error(), "[0]") {
		t.Fatal(e)
	}
	calls := 0
	if _, e = r.Handler(p, nil, nil, func(n ax.Provider) ax.Provider { calls++; return n }); e == nil || calls != 0 {
		t.Fatal("invalid chain ran a constructor")
	}
	r.JWKS = r.Token
	if _, e = r.Decorate(h); e == nil || !strings.Contains(e.Error(), "JWKS") || !strings.Contains(e.Error(), "Token") {
		t.Fatal(e)
	}
}

func TestEndpointMiddleware(t *testing.T) {
	routes := ax.Routes{Authorize: "/auth", Token: "/exchange", UserInfo: "/me"}
	var built int
	mark := func(name string) ax.Middleware {
		return func(next http.Handler) http.Handler {
			built++
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Trace", w.Header().Get("Trace")+name)
				next.ServeHTTP(w, r)
			})
		}
	}
	base := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	outer := ax.EndpointMiddleware{Token: mark("outer-")}
	inner := ax.EndpointMiddleware{
		Authorize: mark("auth"), Token: mark("token"), UserInfo: mark("me"),
		Discovery: mark("discovery"), JWKS: mark("keys"),
	}
	h, err := routes.Decorate(base, outer.Decorate, inner.Decorate)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		"/auth": "auth", "/exchange?x=1": "outer-token", "/me": "me",
		"/.well-known/openid-configuration": "discovery", "/jwks": "keys",
		"/auth/callback": "", "/login": "", "/token": "",
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", path, nil))
		if got := w.Header().Get("Trace"); got != want || w.Code != 204 {
			t.Errorf("%s: status %d trace %q, want 204 %q", path, w.Code, got, want)
		}
	}
	if built != 6 {
		t.Errorf("constructed middleware %d times, want 6", built)
	}
	bad := ax.EndpointMiddleware{Token: func(http.Handler) http.Handler { return http.HandlerFunc(nil) }}
	if h, err := routes.Decorate(base, bad.Decorate); err == nil || h != nil {
		t.Fatal("accepted a typed nil middleware result")
	}
}

func TestPolicyScopeIntersection(t *testing.T) {
	a := ax.Access{Subject: "alice", ClientID: "app", Audience: "api", Scopes: []string{"openid", "profile", "read"}}
	only := func(scope string) ax.Policy {
		return ax.DecisionFunc(func(_ context.Context, in ax.Access) (ax.Decision, error) {
			return ax.Decision{Scopes: []string{"openid", scope}}, nil
		})
	}
	p := ax.AllOf(only("profile"), only("read"))
	d, err := p.Decide(t.Context(), a)
	if err != nil || strings.Join(d.Scopes, " ") != "openid" {
		t.Fatalf("intersection: %v %v", d, err)
	}
	if !errors.Is(ax.Check(t.Context(), p, a), ax.ErrDenied) {
		t.Fatal("partial policy accepted for existing grant")
	}
	for _, s := range []string{"admin", "openid", ""} {
		d, err := ax.AllOf(only(s)).Decide(t.Context(), a)
		if !errors.Is(err, ax.ErrDenied) || len(d.Scopes) != 0 {
			t.Errorf("invalid decision: %v %v", d, err)
		}
	}
}
