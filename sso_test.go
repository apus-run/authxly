package authxly_test

import (
	"context"
	"errors"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/storage/memory"
)

func TestIdentitySatisfiesAuth(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	id := ax.Identity{
		Subject:    "alice",
		SessionRef: "s1",
		AuthTime:   now.Add(-5 * time.Minute),
	}

	if !id.SatisfiesAuth("", false, nil, now) {
		t.Fatal("normal SSO session should satisfy auth")
	}
	if id.SatisfiesAuth("tx1", true, nil, now) {
		t.Fatal("prompt=login must reject old session without fresh proof")
	}
	zero := time.Duration(0)
	if id.SatisfiesAuth("tx1", false, &zero, now) {
		t.Fatal("max_age=0 must reject old session without fresh proof")
	}
	short := 2 * time.Minute
	if id.SatisfiesAuth("tx1", false, &short, now) {
		t.Fatal("max_age=2m must reject 5m old session")
	}
	long := 10 * time.Minute
	if !id.SatisfiesAuth("tx1", false, &long, now) {
		t.Fatal("max_age=10m should accept 5m old session")
	}

	id.ReauthenticatedFor = "tx1"
	if !id.SatisfiesAuth("tx1", true, nil, now) {
		t.Fatal("fresh proof for tx1 should satisfy prompt=login")
	}
	if !id.SatisfiesAuth("tx1", false, &zero, now) {
		t.Fatal("fresh proof for tx1 should satisfy max_age=0")
	}
	if id.SatisfiesAuth("tx2", true, nil, now) {
		t.Fatal("fresh proof for tx1 must not satisfy tx2")
	}
}

func TestLedgerLoginAndMultiTabIsolation(t *testing.T) {
	ctx := t.Context()
	l := ledger.Ledger{Store: memory.New()}
	now := time.Now()
	appA := registerTestClient(t, l, "app-a", ax.GrantTypeAuthorizationCode)
	appB := registerTestClient(t, l, "app-b", ax.GrantTypeAuthorizationCode)
	zero := time.Duration(0)

	if err := l.BeginLogin(ctx, "login-a", "browser-1", appA, "api", "client_id=app-a", true, &zero, now); err != nil {
		t.Fatalf("begin login-a: %v", err)
	}
	if err := l.BeginLogin(ctx, "login-b", "browser-1", appB, "api", "client_id=app-b", false, nil, now); err != nil {
		t.Fatalf("begin login-b: %v", err)
	}

	// Wrong browser cookie must not peek or complete (A25).
	if _, ok, err := l.PeekLogin(ctx, "login-a", "browser-other"); err != nil || ok {
		t.Fatalf("wrong browser peeked login: ok=%v err=%v", ok, err)
	}
	stA, ok, err := l.PeekLogin(ctx, "login-a", "browser-1")
	if err != nil || !ok || stA.ClientID != "app-a" || !stA.Force || stA.MaxAge == nil || *stA.MaxAge != 0 {
		t.Fatalf("peek login-a = %+v, ok=%v, err=%v", stA, ok, err)
	}

	// Complete login-a into consent-a; login-b stays independent (A04).
	accessA := ax.Access{Subject: "alice", ClientID: "app-a", Audience: "api", Scopes: []string{"openid"}}
	if err := l.CompleteLogin(ctx, "login-a", "browser-other", "consent-a", "s1", "proof-a", stA.Query, now, accessA, "https://a.example/cb"); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("wrong browser complete err = %v, want ErrDenied", err)
	}
	if err := l.CompleteLogin(ctx, "login-a", "browser-1", "consent-a", "s1", "proof-a", stA.Query, now, accessA, "https://a.example/cb"); err != nil {
		t.Fatalf("complete login-a: %v", err)
	}
	// One-shot: cannot replay login-a.
	if err := l.CompleteLogin(ctx, "login-a", "browser-1", "consent-a2", "s1", "proof-a", stA.Query, now, accessA, "https://a.example/cb"); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("replay login-a err = %v, want ErrDenied", err)
	}
	// Tab B is still pending and completes independently.
	accessB := ax.Access{Subject: "alice", ClientID: "app-b", Audience: "api", Scopes: []string{"openid"}}
	if err := l.CompleteLogin(ctx, "login-b", "browser-1", "consent-b", "s1", "proof-b", "client_id=app-b", now, accessB, "https://b.example/cb"); err != nil {
		t.Fatalf("complete login-b: %v", err)
	}
	qA, _, err := l.Pending(ctx, "consent-a", "s1", "proof-a")
	if err != nil || qA != "client_id=app-a" {
		t.Fatalf("pending consent-a = %q, %v", qA, err)
	}
	qB, _, err := l.Pending(ctx, "consent-b", "s1", "proof-b")
	if err != nil || qB != "client_id=app-b" {
		t.Fatalf("pending consent-b = %q, %v", qB, err)
	}
}

func TestLedgerLogoutIsolationAndRetry(t *testing.T) {
	ctx := t.Context()
	l := ledger.Ledger{Store: memory.New()}
	now := time.Now()

	// Issue tokens under two different sessions S1 (device 1) and S2 (device 2).
	issue := func(sess, id, code, tok string) {
		if err := l.Begin(ctx, id, sess, "p", "q", now); err != nil {
			t.Fatalf("begin %s: %v", id, err)
		}
		if ok, err := l.Approve(ctx, code, sess, []byte("payload-"+sess), id); err != nil || !ok {
			t.Fatalf("approve %s: ok=%v err=%v", code, ok, err)
		}
		if ok, err := l.Publish(ctx, code, sess, tok); err != nil || !ok {
			t.Fatalf("publish %s: ok=%v err=%v", tok, ok, err)
		}
	}
	issue("s1", "p1", "c1", "t1")
	issue("s2", "p2", "c2", "t2")

	// Cancel logout does not revoke S1.
	if err := l.BeginLogoutConfirm(ctx, "lc-cancel", "s1", "alice", "b1", "pf1", "web", "https://rp.example/bye", "st", now); err != nil {
		t.Fatalf("begin cancel: %v", err)
	}
	if err := l.CancelLogout(ctx, "lc-cancel", "s1", "b1", "pf1"); err != nil {
		t.Fatalf("cancel logout: %v", err)
	}
	if token, err := l.InspectAccessToken(ctx, "t1"); err != nil || token.ID == "" {
		t.Fatalf("cancel must not revoke s1 token: grant=%q err=%v", token.ID, err)
	}

	// Confirm logout for S1 (A17 + A18).
	if err := l.BeginLogoutConfirm(ctx, "lc-ok", "s1", "alice", "b1", "pf2", "web", "https://rp.example/bye", "st", now); err != nil {
		t.Fatalf("begin confirm: %v", err)
	}
	if _, err := l.ConfirmLogout(ctx, "lc-ok", "s1", "wrong-browser", "pf2", now); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("wrong browser confirm err = %v, want ErrDenied", err)
	}
	st, err := l.ConfirmLogout(ctx, "lc-ok", "s1", "b1", "pf2", now)
	if err != nil || st.RedirectURI != "https://rp.example/bye" || st.State != "st" {
		t.Fatalf("confirm logout = %+v, err=%v", st, err)
	}

	// S1 token is immediately revoked; S2 token remains active (A17).
	if token, err := l.InspectAccessToken(ctx, "t1"); err != nil || token.ID != "" {
		t.Fatalf("s1 token must be revoked: grant=%q err=%v", token.ID, err)
	}
	if token, err := l.InspectAccessToken(ctx, "t2"); err != nil || token.ID == "" {
		t.Fatalf("s2 token must remain active: grant=%q err=%v", token.ID, err)
	}
	pending, err := l.LogoutPending(ctx, "s1")
	if err != nil || !pending {
		t.Fatalf("expected logout pending for s1, got %v %v", pending, err)
	}

	// Simulate EndSession timeout -> barrier & pending remain; user logs in again as S3 (A18).
	issue("s3", "p3", "c3", "t3")
	if err := l.RetryLogout(ctx, "s1", func(context.Context, ax.SessionRef) error {
		return context.DeadlineExceeded
	}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("retry timeout err = %v, want DeadlineExceeded", err)
	}
	if pending, err := l.LogoutPending(ctx, "s1"); err != nil || !pending {
		t.Fatalf("pending must remain after timeout: %v %v", pending, err)
	}

	// Retry succeeds for exact S1 only; S2 and S3 remain active.
	var ended []string
	if err := l.RetryLogout(ctx, "s1", func(_ context.Context, ref ax.SessionRef) error {
		ended = append(ended, string(ref))
		return nil
	}); err != nil {
		t.Fatalf("retry end session: %v", err)
	}
	if len(ended) != 1 || ended[0] != "s1" {
		t.Fatalf("ended = %v, want [s1]", ended)
	}
	if pending, err := l.LogoutPending(ctx, "s1"); err != nil || pending {
		t.Fatalf("pending must clear after completion: %v %v", pending, err)
	}
	if token, err := l.InspectAccessToken(ctx, "t3"); err != nil || token.ID == "" {
		t.Fatalf("new session s3 must not be affected by s1 retry: grant=%q err=%v", token.ID, err)
	}
}

func TestConsentAfterLogin(t *testing.T) {
	start := time.Now().UTC()
	for name, at := range map[string]time.Time{
		"zero":    {},
		"earlier": start.Add(-2 * time.Minute),
		"later":   start.Add(9 * time.Minute),
	} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			now := start
			l := ledger.Ledger{Store: memory.New(), Now: func() time.Time { return now }}
			a := ax.Access{Subject: "alice", ClientID: "web", Audience: "api", Scopes: []string{"read"}}
			const redirect = "https://app.example/callback"
			web := registerTestClient(t, l, "web", ax.GrantTypeAuthorizationCode)
			if err := l.BeginLogin(ctx, "login", "browser", web, "api", "request", false, nil, start); err != nil {
				t.Fatal(err)
			}
			now = start.Add(9 * time.Minute)
			complete := func(ref string) error {
				return l.CompleteLogin(ctx, "login", "browser", "consent", ref, "proof", "bound request", at, a, redirect)
			}
			if err := l.RevokeSession(ctx, "old"); err != nil {
				t.Fatal(err)
			}
			if err := l.BeginAccess(ctx, "direct", "old", "proof", "request", now, a, redirect); !errors.Is(err, ax.ErrDenied) {
				t.Errorf("direct consent with ended session: %v", err)
			}
			if err := complete("old"); !errors.Is(err, ax.ErrDenied) {
				t.Errorf("resumed consent with ended session: %v", err)
			}
			if err := complete("new"); err != nil {
				t.Fatal("failed transition consumed login:", err)
			}
			if q, at, err := l.Pending(ctx, "consent", "new", "proof"); err != nil || q != "bound request" || !at.Equal(start) {
				t.Errorf("pending = %q, %v, %v", q, at, err)
			}
			now = start.Add(10 * time.Minute)
			if q, _, err := l.Pending(ctx, "consent", "new", "proof"); err != nil || q != "" {
				t.Errorf("resuming login extended the consent window: %q, %v", q, err)
			}
			var started []string
			_, err := l.DeliverEvents(ctx, 10, func(_ context.Context, e ax.Event) error {
				if e.Kind == ax.EventInteractionStarted {
					started = append(started, e.Reference)
				}
				return nil
			})
			if err != nil || len(started) != 1 || started[0] != "consent" {
				t.Fatalf("started = %v, %v", started, err)
			}
		})
	}
}

func TestConsentBinding(t *testing.T) {
	ctx := t.Context()
	l := ledger.Ledger{Store: memory.New()}
	now := time.Now()
	a := ax.Access{Subject: "alice", ClientID: "app", Audience: "api", Scopes: []string{"read"}}
	const redirect = "https://app.example/callback"
	registerTestClient(t, l, "app", ax.GrantTypeAuthorizationCode)
	if err := l.BeginAccess(ctx, "", "session", "proof", "request", now, a, redirect); !errors.Is(err, ax.ErrDenied) {
		t.Errorf("empty interaction id: %v", err)
	}
	if err := l.BeginAccess(ctx, "id", "session", "proof", "request", now, a, redirect); err != nil {
		t.Fatal(err)
	}
	if err := l.RevokeSession(ctx, "session"); err != nil {
		t.Fatal(err)
	}
	if q, _, err := l.Pending(ctx, "id", "session", "proof"); err != nil || q != "" {
		t.Fatalf("ended session has pending consent: %q, %v", q, err)
	}
	if approved, err := l.Approve(ctx, "code", "session", nil, "id"); err != nil || approved {
		t.Errorf("approval after logout = %v, %v", approved, err)
	}
	if dest, err := l.Deny(ctx, "id", "session", "proof", redirect, "state"); !errors.Is(err, ax.ErrDenied) || dest != "" {
		t.Errorf("denial after logout = %q, %v", dest, err)
	}
}

func TestAuthTimeWindow(t *testing.T) {
	now := time.Unix(1800000000, 0)
	age := time.Minute
	for _, offset := range []time.Duration{-age - time.Second, -age, 0, time.Second} {
		who := ax.Identity{Subject: "alice", SessionRef: "s", AuthTime: now.Add(offset), ReauthenticatedFor: "request"}
		if who.SatisfiesAuth("request", false, &age, now) != (offset >= -age && offset <= 0) {
			t.Errorf("wrong freshness at %v", offset)
		}
	}
}
