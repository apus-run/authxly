package ssohttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/interaction"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/internal/protocol"
	"github.com/apus-run/authxly/storage/memory"
)

type handlerTransport struct{ h http.Handler }

func (t handlerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	t.h.ServeHTTP(w, req)
	resp := w.Result()
	resp.Request = req
	return resp, nil
}

func TestParsePromptAndMaxAge(t *testing.T) {
	for _, tc := range []struct {
		raw                  string
		force, consent, none bool
		wantErr              bool
	}{
		{"", false, false, false, false},
		{"none", false, false, true, false},
		{"login", true, false, false, false},
		{"consent", false, true, false, false},
		{"login consent", true, true, false, false},
		{"none login", false, false, false, true},
		{"login login", false, false, false, true},
		{"select_account", false, false, false, true},
		{" login", false, false, false, true},
	} {
		f, c, n, err := interaction.ParsePrompt(tc.raw)
		if (err != nil) != tc.wantErr {
			t.Fatalf("interaction.ParsePrompt(%q) err=%v, wantErr=%v", tc.raw, err, tc.wantErr)
		}
		if err == nil && (f != tc.force || c != tc.consent || n != tc.none) {
			t.Fatalf("interaction.ParsePrompt(%q) = (%v,%v,%v), want (%v,%v,%v)", tc.raw, f, c, n, tc.force, tc.consent, tc.none)
		}
	}

	for _, tc := range []struct {
		raw     string
		wantNil bool
		want    time.Duration
		wantErr bool
	}{
		{"", true, 0, false},
		{"0", false, 0, false},
		{"300", false, 300 * time.Second, false},
		{"-1", false, 0, true},
		{"abc", false, 0, true},
		{" 60", false, 0, true},
	} {
		d, err := interaction.ParseMaxAge(tc.raw)
		if (err != nil) != tc.wantErr {
			t.Fatalf("interaction.ParseMaxAge(%q) err=%v, wantErr=%v", tc.raw, err, tc.wantErr)
		}
		if err == nil {
			if tc.wantNil && d != nil {
				t.Fatalf("interaction.ParseMaxAge(%q) = %v, want nil", tc.raw, *d)
			}
			if !tc.wantNil && (d == nil || *d != tc.want) {
				t.Fatalf("interaction.ParseMaxAge(%q) = %v, want %v", tc.raw, d, tc.want)
			}
		}
	}
}

func TestLogoutServiceEndToEnd(t *testing.T) {
	store := memory.New()
	book := ledger.Ledger{Store: store}
	ctx := t.Context()

	_, err := book.SaveClient(ctx, ax.Client{GrantTypes: []ax.GrantType{ax.GrantTypeAuthorizationCode},
		ID:                 "web",
		Enabled:            true,
		RedirectURIs:       []string{"https://rp.example/cb"},
		LogoutRedirectURIs: []string{"https://rp.example/bye"},
		Scopes:             []string{"openid"},
		Audiences:          []string{"api"},
	})
	if err != nil {
		t.Fatalf("save client: %v", err)
	}

	issue := func(sess, p, c, tok string) {
		if err := book.Begin(ctx, p, sess, "pf", "q", time.Now()); err != nil {
			t.Fatal(err)
		}
		if ok, err := book.Approve(ctx, c, sess, []byte("ok"), p); err != nil || !ok {
			t.Fatal(err)
		}
		if ok, err := book.Publish(ctx, c, sess, tok); err != nil || !ok {
			t.Fatal(err)
		}
	}
	issue("s1", "p1", "c1", "tok1")
	issue("s2", "p2", "c2", "tok2")

	var failEnd atomic.Bool
	var endedRef atomic.Value
	deps := protocol.Host{
		ClientRegistry: book,
		Store:          store,
		Browser: protocol.Browser{
			Login: ax.CurrentFunc(func(r *http.Request) (ax.Identity, error) {
				c, err := r.Cookie("op")
				if err != nil || c.Value == "" {
					return ax.Identity{}, ax.ErrDenied
				}
				return ax.Identity{Subject: "alice", SessionRef: ax.SessionRef(c.Value), AuthTime: time.Now().Add(-time.Minute)}, nil
			}),
			EndSession: func(_ context.Context, ref ax.SessionRef) error {
				if failEnd.Load() {
					return context.DeadlineExceeded
				}
				endedRef.Store(string(ref))
				return nil
			},
			Logout: func(w http.ResponseWriter, _ *http.Request, v ax.LogoutConfirmation) {
				_ = json.NewEncoder(w).Encode(v)
			},
		},
	}

	const issuer = "https://id.example.org"
	svc := LogoutService{
		Host:   deps,
		Issuer: func(*http.Request) string { return issuer },
		VerifyHint: func(_ context.Context, raw string) (string, string, bool) {
			if raw == "valid-hint" {
				return "web", "alice", true
			}
			return "", "", false
		},
	}

	jar, _ := cookiejar.New(nil)
	cl := &http.Client{
		Transport:     handlerTransport{svc.Handler()},
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	origin, _ := url.Parse(issuer)
	cl.Jar.SetCookies(origin, []*http.Cookie{{Name: "op", Value: "s1", Path: "/", Secure: true}})

	// 1. GET /logout with unregistered redirect URI must clear redirect URI and NOT revoke.
	res, err := cl.Get(issuer + "/logout?client_id=web&post_logout_redirect_uri=https%3A%2F%2Fevil.example%2Fout&state=xyz")
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("GET logout = %v, %v", res, err)
	}
	var c1 ax.LogoutConfirmation
	if err := json.NewDecoder(res.Body).Decode(&c1); err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if c1.PostLogoutRedirectURI != "" {
		t.Fatalf("unregistered logout redirect must be stripped, got %q", c1.PostLogoutRedirectURI)
	}
	if token, err := book.InspectAccessToken(ctx, "tok1"); err != nil || token.ID == "" {
		t.Fatal("GET /logout must not revoke token")
	}

	post := func(c *http.Client, orig string, form url.Values) *http.Response {
		req, err := http.NewRequest("POST", issuer+"/logout", strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if orig != "" {
			req.Header.Set("Origin", orig)
		}
		r, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	// 2. Missing Origin, wrong CSRF, or missing browser binding cookie -> 403 with zero state change (A25).
	r := post(cl, "", url.Values{"id": {c1.ID}, "csrf": {c1.CSRF}, "decision": {"confirm"}})
	r.Body.Close()
	if r.StatusCode != 403 {
		t.Fatalf("missing origin = %d, want 403", r.StatusCode)
	}
	r = post(cl, issuer, url.Values{"id": {c1.ID}, "csrf": {"bad"}, "decision": {"confirm"}})
	r.Body.Close()
	if r.StatusCode != 403 {
		t.Fatalf("wrong csrf = %d, want 403", r.StatusCode)
	}
	noBindJar, _ := cookiejar.New(nil)
	noBindJar.SetCookies(origin, []*http.Cookie{{Name: "op", Value: "s1", Path: "/", Secure: true}})
	noBind := &http.Client{Transport: handlerTransport{svc.Handler()}, Jar: noBindJar}
	r = post(noBind, issuer, url.Values{"id": {c1.ID}, "csrf": {c1.CSRF}, "decision": {"confirm"}})
	r.Body.Close()
	if r.StatusCode != 403 {
		t.Fatalf("missing browser cookie = %d, want 403", r.StatusCode)
	}

	// 3. Oversized body returns 413.
	big := strings.Repeat("a", maxFormBytes+100)
	r = post(cl, issuer, url.Values{"id": {big}, "csrf": {"x"}})
	r.Body.Close()
	if r.StatusCode != 413 {
		t.Fatalf("oversized body = %d, want 413", r.StatusCode)
	}

	// 4. Cancel consumes c1 without revoking tok1.
	r = post(cl, issuer, url.Values{"id": {c1.ID}, "csrf": {c1.CSRF}, "decision": {"cancel"}})
	r.Body.Close()
	if r.StatusCode != 200 {
		t.Fatalf("cancel = %d, want 200", r.StatusCode)
	}
	if token, err := book.InspectAccessToken(ctx, "tok1"); err != nil || token.ID == "" {
		t.Fatal("cancel must not revoke tok1")
	}

	// 5. RP-initiated POST with id_token_hint renders confirmation (no auto-logout).
	r = post(cl, "", url.Values{"id_token_hint": {"valid-hint"}, "post_logout_redirect_uri": {"https://rp.example/bye"}, "state": {"s123"}})
	if r.StatusCode != 200 {
		t.Fatalf("RP POST logout = %d, want 200", r.StatusCode)
	}
	var c2 ax.LogoutConfirmation
	if err := json.NewDecoder(r.Body).Decode(&c2); err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if c2.PostLogoutRedirectURI != "https://rp.example/bye" || c2.State != "s123" || c2.ClientID != "web" {
		t.Fatalf("unexpected confirm = %+v", c2)
	}

	// 6. Confirm with EndSession timeout -> 503, barrier set, pending kept (A18).
	failEnd.Store(true)
	r = post(cl, issuer, url.Values{"id": {c2.ID}, "csrf": {c2.CSRF}, "decision": {"confirm"}})
	r.Body.Close()
	if r.StatusCode != 503 {
		t.Fatalf("end timeout = %d, want 503", r.StatusCode)
	}
	if token, err := book.InspectAccessToken(ctx, "tok1"); err != nil || token.ID != "" {
		t.Fatal("tok1 must be revoked even when EndSession times out")
	}
	if token, err := book.InspectAccessToken(ctx, "tok2"); err != nil || token.ID == "" {
		t.Fatal("tok2 (other device) must remain active")
	}
	if pending, err := book.LogoutPending(ctx, "s1"); err != nil || !pending {
		t.Fatalf("s1 must be pending logout: %v %v", pending, err)
	}

	// 7. Retry EndSession succeeds for exact s1.
	failEnd.Store(false)
	if err := book.RetryLogout(ctx, "s1", deps.Browser.EndSession); err != nil {
		t.Fatalf("retry end: %v", err)
	}
	if got, _ := endedRef.Load().(string); got != "s1" {
		t.Fatalf("endedRef = %q, want s1", got)
	}
	if pending, err := book.LogoutPending(ctx, "s1"); err != nil || pending {
		t.Fatalf("s1 pending should be cleared: %v %v", pending, err)
	}

	// 8. Fresh happy-path confirm redirects 303 to post_logout_redirect_uri with state (A17).
	cl.Jar.SetCookies(origin, []*http.Cookie{{Name: "op", Value: "s2", Path: "/", Secure: true}})
	res, err = cl.Get(issuer + "/logout?id_token_hint=valid-hint&post_logout_redirect_uri=https%3A%2F%2Frp.example%2Fbye&state=ok9")
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("GET s2 logout = %v %v", res, err)
	}
	var c3 ax.LogoutConfirmation
	if err := json.NewDecoder(res.Body).Decode(&c3); err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	r = post(cl, issuer, url.Values{"id": {c3.ID}, "csrf": {c3.CSRF}, "decision": {"confirm"}})
	r.Body.Close()
	if r.StatusCode != 303 {
		t.Fatalf("s2 confirm = %d, want 303", r.StatusCode)
	}
	loc, err := r.Location()
	if err != nil || loc.String() != "https://rp.example/bye?state=ok9" {
		t.Fatalf("redirect = %v, %v", loc, err)
	}
	if token, err := book.InspectAccessToken(ctx, "tok2"); err != nil || token.ID != "" {
		t.Fatal("tok2 must be revoked after s2 logout")
	}
	if got, _ := endedRef.Load().(string); got != "s2" {
		t.Fatalf("endedRef = %q, want s2", got)
	}
}
