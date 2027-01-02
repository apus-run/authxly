package authxly_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/browser"
)

func TestInteractionBinding(t *testing.T) {
	const issuer = "https://id.example"
	const page = issuer + "/decision"
	for _, tc := range []struct {
		method, target, body string
		origins              []string
	}{
		{"GET", page + "?id=one&id=two", "", nil},
		{"GET", page + "?id=one&csrf=two", "", nil},
		{"PUT", page, "id=one&csrf=two", []string{issuer}},
		{"POST", page + "?id=one", "id=one&csrf=two", []string{issuer}},
		{"POST", page, "id=one&csrf=two", nil},
		{"POST", page, "id=one&csrf=two", []string{issuer, issuer}},
		{"POST", page, "id=one&csrf=two&csrf=three", []string{issuer}},
		{"POST", page, "id=one&id=two&csrf=three", []string{issuer}},
		{"POST", page, "id=one&csrf=two&scope=" + strings.Repeat("s", 16<<10), []string{issuer}},
	} {
		r := httptest.NewRequest(tc.method, tc.target, strings.NewReader(tc.body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header["Origin"] = tc.origins
		if _, err := ax.Bind(r); !ax.IsDenied(err) {
			t.Errorf("accepted %s %s with %d origins, body length %d", tc.method, tc.target, len(tc.origins), len(tc.body))
		}
	}
	w := httptest.NewRecorder()
	ax.Redirect{}.ServeHTTP(w, httptest.NewRequest(http.MethodGet, page, nil))
	if w.Code != http.StatusForbidden || w.Header().Get("Location") != "" {
		t.Fatal("empty redirect delivered")
	}
}

type formActions struct {
	action string
	choice ax.GrantDecision
}

func (a *formActions) Get(ax.Binding) (ax.FormPrompt, error) {
	a.action = "get"
	return ax.FormPrompt{Prompt: ax.Prompt{ID: "one"}}, nil
}
func (a *formActions) Resume(ax.Binding) (ax.Redirect, error) {
	a.action = "resume"
	return ax.Redirect(browser.To("/next")), nil
}
func (a *formActions) Deny(ax.Binding) (ax.Redirect, error) {
	a.action = "deny"
	return ax.Redirect{}, errors.Join(ax.ErrDenied, ax.ErrCommitUnknown)
}
func (a *formActions) Approve(_ ax.Binding, d ax.GrantDecision) (ax.Redirect, error) {
	a.action, a.choice = "approve", d
	return ax.Redirect(browser.To("/next")), nil
}

func TestFormUI(t *testing.T) {
	if ax.FormUI("/choose", nil) != nil {
		t.Fatal("missing renderer enabled UI")
	}
	for _, tc := range []struct {
		form, action string
		status       int
	}{
		{"", "get", 200},
		{"decision=resume", "resume", 303},
		{"decision=deny", "deny", 503},
		{"decision=approve&scope=read&offline=yes&remember=yes", "approve", 303},
		{"scope=read", "", 403},
		{"decision=unknown", "", 403},
		{"decision=approve&decision=deny", "", 403},
		{"decision=approve&scope=offline_access", "", 403},
		{"decision=approve&offline=no", "", 403},
		{"decision=approve&remember=yes&remember=yes", "", 403},
	} {
		t.Run(tc.form, func(t *testing.T) {
			a := new(formActions)
			path, h := ax.FormUI("/choose", func(w http.ResponseWriter, r *http.Request, p ax.FormPrompt) {
				if r.Method != "GET" || p.ID != "one" {
					t.Fatal("unexpected prompt")
				}
				_, _ = w.Write([]byte(p.ID))
			})(a)
			if path != "/choose" {
				t.Fatal(path)
			}
			r := httptest.NewRequest("GET", path+"?id=one", nil)
			if tc.form != "" {
				r = httptest.NewRequest("POST", path, strings.NewReader("id=one&csrf=proof&"+tc.form))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				r.Header.Set("Origin", "https://id.example")
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || a.action != tc.action {
				t.Fatalf("HTTP %d action %q", w.Code, a.action)
			}
			if (w.Header().Get("Location") == "/next") != (tc.status == 303) || (tc.status >= 400 && w.Body.Len() != 0) {
				t.Fatal("unexpected response")
			}
			if tc.action == "get" && w.Body.String() != "one" {
				t.Fatal("missing prompt")
			}
			if tc.action == "approve" && (!a.choice.Offline || !a.choice.Remember || !slices.Equal(a.choice.Scopes, []string{"read", "offline_access"})) {
				t.Fatalf("choice %+v", a.choice)
			}
		})
	}
}
