package authxly_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/storage/memory"
)

func TestSessionIDPairwiseIsolation(t *testing.T) {
	sidA1 := ax.SessionID("https://id.example", "rp-a", "sess-1")
	sidA2 := ax.SessionID("https://id.example", "rp-a", "sess-1")
	sidB := ax.SessionID("https://id.example", "rp-b", "sess-1")
	sidOtherIss := ax.SessionID("https://id2.example", "rp-a", "sess-1")
	sidOtherRef := ax.SessionID("https://id.example", "rp-a", "sess-2")

	if sidA1 == "" || sidA1 != sidA2 {
		t.Fatalf("expected deterministic non-empty sid, got %q vs %q", sidA1, sidA2)
	}
	if strings.Contains(sidA1, "sess-1") {
		t.Fatalf("sid must not leak raw sessionRef: %q", sidA1)
	}
	if sidA1 == sidB || sidA1 == sidOtherIss || sidA1 == sidOtherRef {
		t.Fatalf("sid must be pairwise unique across client/issuer/session: a=%q b=%q iss=%q ref=%q", sidA1, sidB, sidOtherIss, sidOtherRef)
	}
	if ax.SessionID("https://id.example", "", "sess-1") != "" || ax.SessionID("https://id.example", "rp-a", "") != "" {
		t.Fatalf("expected empty sid when clientID or sessionRef is empty")
	}
}

func TestClientBackChannelLogoutURIValidation(t *testing.T) {
	ctx := context.Background()
	l := ledger.Ledger{Store: memory.New(), Issuer: "https://id.example"}

	_, err := l.SaveClient(ctx, ax.Client{GrantTypes: []ax.GrantType{ax.GrantTypeAuthorizationCode},
		ID:                   "rp-insecure",
		Enabled:              true,
		BackChannelLogoutURI: "http://rp.example/logout",
		RedirectURIs:         []string{"https://rp.example/cb"},
		Scopes:               []string{"openid"},
		Audiences:            []string{"api"},
	})
	if !errors.Is(err, ax.ErrInvalid) {
		t.Fatalf("expected ErrInvalid for non-HTTPS BackChannelLogoutURI, got %v", err)
	}

	saved, err := l.SaveClient(ctx, ax.Client{GrantTypes: []ax.GrantType{ax.GrantTypeAuthorizationCode},
		ID:                   "rp-https",
		Enabled:              true,
		BackChannelLogoutURI: "https://rp.example/backchannel-logout",
		RedirectURIs:         []string{"https://rp.example/cb"},
		Scopes:               []string{"openid"},
		Audiences:            []string{"api"},
	})
	if err != nil {
		t.Fatalf("SaveClient valid HTTPS BackChannelLogoutURI failed: %v", err)
	}
	got, ok, err := l.LookupClient(ctx, string(saved.ID))
	if err != nil || !ok || got.BackChannelLogoutURI != "https://rp.example/backchannel-logout" {
		t.Fatalf("LookupClient mismatch: ok=%v err=%v got=%+v", ok, err, got)
	}
}

func TestBackChannelLogoutMultiRPNonBlockingAndIdempotentRetry(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	l := ledger.Ledger{
		Store:  memory.New(),
		Issuer: "https://id.example",
		Now:    func() time.Time { return now },
	}

	// Register two RPs.
	for _, id := range []string{"rp-a", "rp-b"} {
		if _, err := l.SaveClient(ctx, ax.Client{GrantTypes: []ax.GrantType{ax.GrantTypeAuthorizationCode},
			ID:                   ax.ClientID(id),
			Enabled:              true,
			BackChannelLogoutURI: "https://" + id + ".example/bcl",
			RedirectURIs:         []string{"https://" + id + ".example/cb"},
			Scopes:               []string{"openid"},
			Audiences:            []string{"api"},
		}); err != nil {
			t.Fatalf("SaveClient %s: %v", id, err)
		}
	}

	// Same browser session logs into rp-a via interactive Approve and rp-b via ApproveSilent.
	accessA := ax.Access{Subject: "alice", ClientID: "rp-a", Audience: "api", Scopes: []string{"openid"}}
	if err := l.BeginAccess(ctx, "p-a", "sess-1", "proof-a", "q=a", now, accessA, "https://rp-a.example/cb"); err != nil {
		t.Fatalf("BeginAccess rp-a: %v", err)
	}
	if ok, err := l.Approve(ctx, "code-a", "sess-1", []byte("body-a"), "p-a"); err != nil || !ok {
		t.Fatalf("Approve rp-a: ok=%v err=%v", ok, err)
	}
	accessB := ax.Access{Subject: "alice", ClientID: "rp-b", Audience: "api", Scopes: []string{"openid"}}
	if ok, err := l.ApproveSilent(ctx, "code-b", "sess-1", []byte("body-b"), accessB, "https://rp-b.example/cb"); err != nil || !ok {
		t.Fatalf("ApproveSilent rp-b: ok=%v err=%v", ok, err)
	}

	// Confirm central logout -> atomically enqueues 2 jobs (rp-a and rp-b).
	if err := l.BeginLogoutConfirm(ctx, "lc-1", "sess-1", "alice", "br-1", "csrf-1", "rp-a", "", "", now); err != nil {
		t.Fatalf("BeginLogoutConfirm: %v", err)
	}
	if _, err := l.ConfirmLogout(ctx, "lc-1", "sess-1", "br-1", "csrf-1", now); err != nil {
		t.Fatalf("ConfirmLogout: %v", err)
	}

	pending, err := l.PendingLogoutJobs(ctx)
	if err != nil || pending != 2 {
		t.Fatalf("expected 2 pending logout jobs, got %d (err=%v)", pending, err)
	}

	// Pass 1: rp-a fails temporarily; rp-b MUST still succeed in the same pass (no HOL blocking).
	var firstAEventID string
	var deliveredClients []string
	report1, err := l.DeliverLogoutJobs(ctx, 10, func(_ context.Context, job ax.LogoutJob) error {
		wantSID := ax.SessionID("https://id.example", string(job.ClientID), "sess-1")
		if job.SID != wantSID || job.Subject != "alice" || job.SessionRef != "sess-1" || job.EventID == "" {
			t.Errorf("unexpected job payload: %+v (wantSID=%q)", job, wantSID)
		}
		if job.ClientID == "rp-a" {
			firstAEventID = job.EventID
			return errors.New("rp-a 503 temporary outage")
		}
		deliveredClients = append(deliveredClients, string(job.ClientID))
		return nil
	})
	if err != nil {
		t.Fatalf("DeliverLogoutJobs pass 1 error: %v", err)
	}
	if report1.Delivered != 1 || report1.Failed != 1 {
		t.Fatalf("pass 1 report = %+v, want Delivered=1 Failed=1", report1)
	}
	if len(deliveredClients) != 1 || deliveredClients[0] != "rp-b" {
		t.Fatalf("expected rp-b delivered in pass 1, got %v", deliveredClients)
	}

	// Still 1 job pending (rp-a).
	pending, err = l.PendingLogoutJobs(ctx)
	if err != nil || pending != 1 {
		t.Fatalf("expected 1 pending job after pass 1, got %d (err=%v)", pending, err)
	}

	// Pass 2: rp-a recovers and receives the EXACT same EventID (jti idempotency).
	var retryAEventID string
	report2, err := l.DeliverLogoutJobs(ctx, 10, func(_ context.Context, job ax.LogoutJob) error {
		if job.ClientID != "rp-a" {
			t.Errorf("expected only rp-a on retry, got %q", job.ClientID)
		}
		retryAEventID = job.EventID
		return nil
	})
	if err != nil {
		t.Fatalf("DeliverLogoutJobs pass 2 error: %v", err)
	}
	if report2.Delivered != 1 || report2.Failed != 0 {
		t.Fatalf("pass 2 report = %+v, want Delivered=1 Failed=0", report2)
	}
	if retryAEventID != firstAEventID {
		t.Fatalf("retry EventID changed: first=%q retry=%q", firstAEventID, retryAEventID)
	}

	pending, err = l.PendingLogoutJobs(ctx)
	if err != nil || pending != 0 {
		t.Fatalf("expected 0 pending jobs after pass 2, got %d (err=%v)", pending, err)
	}

	// Verify outbox recorded both backchannel_logout.failed and backchannel_logout.sent events.
	var kinds []string
	if _, err := l.DeliverEvents(ctx, 100, func(_ context.Context, ev ax.Event) error {
		kinds = append(kinds, ev.Kind)
		return nil
	}); err != nil {
		t.Fatalf("DeliverEvents: %v", err)
	}
	var sentCount, failedCount int
	for _, k := range kinds {
		switch k {
		case ax.EventBackChannelLogoutSent:
			sentCount++
		case ax.EventBackChannelLogoutFailed:
			failedCount++
		}
	}
	if sentCount != 2 || failedCount != 1 {
		t.Fatalf("outbox counts: sent=%d failed=%d (all=%v), want sent=2 failed=1", sentCount, failedCount, kinds)
	}
}

func TestRevokeSessionEnqueuesBackChannelLogoutJobs(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 27, 11, 0, 0, 0, time.UTC)
	l := ledger.Ledger{
		Store:  memory.New(),
		Issuer: "https://id.example",
		Now:    func() time.Time { return now },
	}
	registerTestClient(t, l, "rp-admin", ax.GrantTypeAuthorizationCode)
	access := ax.Access{Subject: "bob", ClientID: "rp-admin", Audience: "api", Scopes: []string{"openid"}}
	if ok, err := l.ApproveSilent(ctx, "code-admin", "sess-admin", []byte("b"), access, "https://rp-admin.example/cb"); err != nil || !ok {
		t.Fatalf("ApproveSilent: ok=%v err=%v", ok, err)
	}
	if err := l.RevokeSession(ctx, "sess-admin"); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	var got ax.LogoutJob
	rep, err := l.DeliverLogoutJobs(ctx, 10, func(_ context.Context, job ax.LogoutJob) error {
		got = job
		return nil
	})
	if err != nil || rep.Delivered != 1 || got.ClientID != "rp-admin" || got.Subject != "bob" || got.SID != ax.SessionID("https://id.example", "rp-admin", "sess-admin") {
		t.Fatalf("unexpected RevokeSession delivery: rep=%+v err=%v job=%+v", rep, err, got)
	}
}

func TestValidateLogoutTokenClaims(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	valid := func() ax.BackChannelLogoutClaims {
		return ax.BackChannelLogoutClaims{
			Issuer:   "https://id.example",
			Subject:  "alice",
			Audience: "rp-a",
			IssuedAt: now.Unix(),
			Expires:  now.Add(2 * time.Minute).Unix(),
			JTI:      "evt-1",
			SID:      "sid-1",
			Events:   map[string]any{ax.BackChannelLogoutEventURI: map[string]any{}},
		}
	}

	if err := ax.ValidateLogoutTokenClaims(valid(), "https://id.example", "rp-a", now, 30*time.Second); err != nil {
		t.Fatalf("valid claims rejected: %v", err)
	}
	// Array aud is valid per JWT spec when it contains clientID.
	cArr := valid()
	cArr.Audience = []any{"rp-a"}
	if err := ax.ValidateLogoutTokenClaims(cArr, "https://id.example", "rp-a", now, 30*time.Second); err != nil {
		t.Fatalf("array audience rejected: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*ax.BackChannelLogoutClaims)
	}{
		{"wrong_issuer", func(c *ax.BackChannelLogoutClaims) { c.Issuer = "https://evil.example" }},
		{"wrong_aud", func(c *ax.BackChannelLogoutClaims) { c.Audience = "rp-b" }},
		{"missing_jti", func(c *ax.BackChannelLogoutClaims) { c.JTI = "" }},
		{"missing_sub_and_sid", func(c *ax.BackChannelLogoutClaims) { c.Subject = ""; c.SID = "" }},
		{"forbidden_nonce", func(c *ax.BackChannelLogoutClaims) { c.Nonce = "n-123" }},
		{"missing_events", func(c *ax.BackChannelLogoutClaims) { c.Events = nil }},
		{"wrong_event_uri", func(c *ax.BackChannelLogoutClaims) { c.Events = map[string]any{"urn:other": map[string]any{}} }},
		{"non_object_event", func(c *ax.BackChannelLogoutClaims) { c.Events = map[string]any{ax.BackChannelLogoutEventURI: "bad"} }},
		{"future_iat", func(c *ax.BackChannelLogoutClaims) { c.IssuedAt = now.Add(2 * time.Minute).Unix() }},
		{"expired", func(c *ax.BackChannelLogoutClaims) { c.Expires = now.Add(-2 * time.Minute).Unix() }},
	}
	for _, tc := range cases {
		c := valid()
		tc.mutate(&c)
		if err := ax.ValidateLogoutTokenClaims(c, "https://id.example", "rp-a", now, 30*time.Second); err == nil {
			t.Errorf("case %s: expected error, got nil", tc.name)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDeliverBackChannelHTTP(t *testing.T) {
	ctx := context.Background()
	var gotToken, gotCT, gotMethod, gotURL string
	status := http.StatusOK
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			gotMethod = r.Method
			gotURL = r.URL.String()
			gotCT = r.Header.Get("Content-Type")
			if err := r.ParseForm(); err != nil {
				return nil, err
			}
			gotToken = r.PostForm.Get("logout_token")
			rec := httptest.NewRecorder()
			rec.WriteHeader(status)
			return rec.Result(), nil
		}),
	}

	// Reject non-HTTPS target URI.
	if err := ax.DeliverBackChannelHTTP(ctx, client, "http://rp.example/bcl", "tok-1"); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("expected ErrDenied for non-HTTPS URI, got %v", err)
	}

	// 200 OK succeeds.
	if err := ax.DeliverBackChannelHTTP(ctx, client, "https://rp.example/bcl", "signed.jwt.token"); err != nil {
		t.Fatalf("DeliverBackChannelHTTP 200 failed: %v", err)
	}
	if gotMethod != http.MethodPost || gotURL != "https://rp.example/bcl" || gotToken != "signed.jwt.token" || gotCT != "application/x-www-form-urlencoded" {
		t.Fatalf("unexpected delivered request: method=%q url=%q ct=%q token=%q", gotMethod, gotURL, gotCT, gotToken)
	}

	// 204 No Content succeeds.
	status = http.StatusNoContent
	if err := ax.DeliverBackChannelHTTP(ctx, client, "https://rp.example/bcl", "signed.jwt.token"); err != nil {
		t.Fatalf("DeliverBackChannelHTTP 204 failed: %v", err)
	}

	// 500 Internal Server Error fails.
	status = http.StatusInternalServerError
	if err := ax.DeliverBackChannelHTTP(ctx, client, "https://rp.example/bcl", "signed.jwt.token"); err == nil {
		t.Fatalf("expected error on 500 status")
	}
}

func TestBackChannelRejectsRedirects(t *testing.T) {
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	for _, status := range []int{301, 302, 303, 307, 308} {
		for _, custom := range []bool{false, true} {
			calls, checks := 0, 0
			transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				w := httptest.NewRecorder()
				if calls == 1 {
					w.Header().Set("Location", "/other")
					w.WriteHeader(status)
				} else {
					w.WriteHeader(http.StatusOK)
				}
				return w.Result(), nil
			})
			var client *http.Client
			if custom {
				http.DefaultTransport = original
				client = &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { checks++; return nil }}
			} else {
				http.DefaultTransport = transport
			}
			err := ax.DeliverBackChannelHTTP(t.Context(), client, "https://rp.example/logout", "fixture")
			if err == nil || calls != 1 || checks != 0 {
				t.Errorf("status=%d custom=%t requests=%d redirect callbacks=%d err=%v", status, custom, calls, checks, err)
			}
			if custom && client.CheckRedirect(nil, nil) != nil {
				t.Fatal("caller redirect policy changed")
			}
		}
	}
}
