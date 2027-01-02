package consumer

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/memory"
)

const issuer = "https://id.example"

func TestLogoutFailure(t *testing.T) {
	failure := errors.New("private dependency detail")
	var loginErr error
	var confirmation ax.LogoutConfirmation
	ends := 0
	browser := ax.Browser{
		Login: ax.CurrentFunc(func(*http.Request) (ax.Identity, error) {
			if loginErr != nil {
				return ax.Identity{}, loginErr
			}
			return ax.Identity{Subject: "alice", SessionRef: "session", AuthTime: time.Now()}, nil
		}),

		UI:     func(ax.FormInteractions) (string, http.Handler) { return "/interaction", http.NotFoundHandler() },
		Logout: func(_ http.ResponseWriter, _ *http.Request, c ax.LogoutConfirmation) { confirmation = c },
		EndSession: func(_ context.Context, ref ax.SessionRef) error {
			if ref != "session" {
				t.Fatal("wrong session")
			}
			ends++
			if ends == 1 {
				return failure
			}
			return nil
		},
	}
	clients, err := ax.NewStaticClients(ax.StaticClient{
		Client: ax.Client{ID: "web", Enabled: true, Revision: "1",
			GrantTypes:   []ax.GrantType{ax.GrantTypeAuthorizationCode},
			RedirectURIs: []string{"https://rp.example/callback"},
			Scopes:       []string{"openid"}, Audiences: []string{"api"}},
		Secret: rand.Text() + rand.Text(),
	})
	if err != nil {
		t.Fatal(err)
	}
	config := ax.Config{Issuer: issuer, Audience: "api", Store: memory.New(), Clients: clients,
		Status: ax.StatusFunc(func(context.Context, ax.SessionRef, ax.SubjectID) (bool, error) { return true, nil }),
		Policy: ax.PolicyFunc(func(context.Context, ax.Access) (bool, error) { return true, nil }),
	}
	handler, endpoint := provider(t, config, browser)
	request := func(method string, form url.Values, cookies []*http.Cookie, want int) []*http.Cookie {
		t.Helper()
		r := httptest.NewRequest(method, endpoint, strings.NewReader(form.Encode()))
		if method == "POST" {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Origin", issuer)
		}
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Location") != "" || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), failure.Error()) {
			t.Fatalf("unexpected logout response for %s, got %d, want %d", method, w.Code, want)
		}
		return w.Result().Cookies()
	}

	loginErr = ax.ErrDenied
	request("GET", nil, nil, 200)
	loginErr = failure
	request("GET", nil, nil, 503)
	if confirmation.ID != "" || ends != 0 {
		t.Fatal("unexpected interaction")
	}

	loginErr = nil
	cookies := request("GET", nil, nil, 200)
	if confirmation.ID == "" || confirmation.CSRF == "" {
		t.Fatal("missing confirmation")
	}
	form := url.Values{"id": {confirmation.ID}, "csrf": {confirmation.CSRF}, "decision": {"confirm"}}
	loginErr = http.ErrNoCookie
	request("POST", form, cookies, 403)
	loginErr = failure
	request("POST", form, cookies, 503)
	if ends != 0 {
		t.Fatal("logout started during login outage")
	}

	// The same confirmation must still work. Once EndSession fails, only
	// the host's pending work can be retried, not the browser confirmation.
	loginErr = nil
	request("POST", form, cookies, 503)
	if ends != 1 {
		t.Fatal("confirmation did not survive login outage")
	}
	request("POST", form, cookies, 403)
	if ends != 1 {
		t.Fatal("replayed confirmation called EndSession")
	}
	admin, err := ax.NewAdmin(issuer, config.Store)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := admin.RetryLogout(t.Context(), "session", browser.EndSession); err != nil {
			t.Fatal(err)
		}
	}
	if ends != 2 {
		t.Fatalf("EndSession calls = %d, want 2", ends)
	}
}
