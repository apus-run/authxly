package authxly_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/protocol"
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
		s := ax.StatusFunc(func(context.Context, ax.SessionRef, ax.SubjectID) (bool, error) { return tc.ok, tc.err })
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
		ax.StatusFunc(func(context.Context, ax.SessionRef, ax.SubjectID) (bool, error) { cancel(); return true, nil }),
		"sid",
	)
	if !errors.Is(ax.Check(ctx, p, ax.Access{Subject: "alice", ClientID: "app", Audience: "api", Scopes: []string{"read"}}), context.Canceled) {
		t.Fatal("cancel lost")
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

func TestBoundDenialReasons(t *testing.T) {
	deps := protocol.Host{Browser: protocol.Browser{Policy: ax.PolicyFunc(func(context.Context, ax.Access) (bool, error) { return false, nil })}}
	a := ax.Access{Subject: "user", ClientID: "web", Audience: "api", Scopes: []string{"read"}}
	for _, tc := range []struct {
		active bool
		want   ax.Reason
	}{{false, ax.ReasonSessionInactive}, {true, ax.ReasonScopeDenied}} {
		deps.Browser.Status = ax.StatusFunc(func(context.Context, ax.SessionRef, ax.SubjectID) (bool, error) { return tc.active, nil })
		err := deps.Bound(t.Context(), "s", a)
		var d *ax.Denial
		if !errors.Is(err, ax.ErrDenied) || !errors.As(err, &d) || d.Reason != tc.want || err.Error() != ax.ErrDenied.Error() {
			t.Errorf("want diagnostic %v, got %v", tc.want, err)
		}
	}
	deps.Browser.Status = ax.StatusFunc(func(context.Context, ax.SessionRef, ax.SubjectID) (bool, error) {
		return false, context.DeadlineExceeded
	})
	if err := deps.Bound(t.Context(), "s", a); !errors.Is(err, context.DeadlineExceeded) || ax.IsDenied(err) {
		t.Fatalf("lost host failure: %v", err)
	}
}
