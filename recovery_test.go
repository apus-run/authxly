package authxly_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/model"
	"github.com/apus-run/authxly/storage/memory"
)

func TestLogoutFairness(t *testing.T) {
	c := t.Context()
	l := ledger.Ledger{Store: memory.New()}
	for _, id := range []string{"offline", "available"} {
		if e := l.RevokeSession(c, id); e != nil {
			t.Fatal(e)
		}
	}
	attempts := 0
	end := func(_ context.Context, id ax.SessionRef) error {
		attempts++
		if attempts == 1 && id == "offline" {
			return context.DeadlineExceeded
		}
		if attempts == 2 && id == "available" || attempts == 3 && id == "offline" {
			return nil
		}
		return ax.ErrDenied
	}
	if n, e := l.RetryLogouts(c, 10, end); n != 0 || !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal(n, e)
	}
	if n, e := l.RetryLogouts(c, 10, end); n != 2 || e != nil || attempts != 3 {
		t.Fatal(n, e, attempts)
	}
}

func TestDeliverEventsLeaseAndIssuer(t *testing.T) {
	c := t.Context()
	l := ledger.Ledger{Store: memory.New()}
	if err := l.RevokeSession(c, "sess-1"); err != nil {
		t.Fatal(err)
	}
	var got []ax.Event
	l.Issuer = "https://id.example.org"
	n, err := l.DeliverEvents(c, 10, func(_ context.Context, e ax.Event) error {
		got = append(got, e)
		return nil
	})
	if err != nil || n != 1 || len(got) != 1 {
		t.Fatalf("DeliverEvents = (%d, %v), got=%d", n, err, len(got))
	}
	if got[0].Issuer != "https://id.example.org" || got[0].Kind != ax.EventSessionLogoutPending {
		t.Fatalf("unexpected event: %+v", got[0])
	}
}

func TestMaintenance(t *testing.T) {
	c := t.Context()
	s := memory.New()
	l := ledger.Ledger{Store: s}
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	if ax.Ready(c, s, "a") == nil {
		t.Fatal("blank")
	}
	must(ax.Checkpoint(c, s, "", "a"))
	must(ax.Checkpoint(c, s, "a", "b"))
	if ax.Ready(c, s, "a") == nil || ax.Checkpoint(c, s, "a", "c") == nil || ax.Checkpoint(c, s, "b", "a") == nil {
		t.Fatal("rollback")
	}
	must(ax.Ready(c, s, "b"))
	old := memory.New()
	must(ax.Checkpoint(c, old, "", "a"))
	if ax.Ready(c, old, "b") == nil {
		t.Fatal("stale snapshot")
	}
	must(setValue(c, s, "logout/x", []byte("true")))
	must(setValue(c, s, "f/x", []byte("true")))
	must(setValue(c, s, "t/y", []byte(`{"Expires":"2020-01-01T00:00:00Z"}`)))
	for range 2 {
		must(l.Backfill(c, "logout", "x"))
		must(l.Backfill(c, "t", "y"))
	}
	if n, e := l.Cleanup(c, 2); e != nil || n != 1 {
		t.Fatal(n, e)
	}
	if e := l.Reclaim(c, "f", "x", time.Now()); e == nil {
		t.Fatal("pending")
	}
	n, e := l.RetryLogouts(c, 5, func(context.Context, ax.SessionRef) error { return nil })
	must(e)
	if n != 1 {
		t.Fatal(n)
	}
	calls := 0
	apply := func(tx ax.Tx) error { calls++; return nil }
	must(ax.UpdateOnce(c, s, "job", apply))
	for _, k := range []string{"receipt", "f"} {
		id := "job"
		if k == "f" {
			id = "x"
		}
		if l.Reclaim(c, k, id, time.Now().Add(time.Hour)) == nil {
			t.Fatal("early")
		}
		must(l.Reclaim(c, k, id, time.Now().Add(-time.Hour)))
	}
	// Archived revocation barrier must stay enforced and not revive f/x.
	must(l.RevokeSession(c, "x"))
	must(l.RetryLogout(c, "x", func(context.Context, ax.SessionRef) error { t.Fatal("revived"); return nil }))
	if _, e := ax.Get(c, s, "f/x"); !errors.Is(e, ax.ErrNotFound) {
		t.Fatal(e)
	}
	// Archived receipt must still prevent replay.
	if e := ax.UpdateOnce(c, s, "job", apply); e != nil || calls != 1 {
		t.Fatal("replayed", e)
	}
}

func TestOutboxDeliveryAndRedaction(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	s := memory.New()
	l := ledger.Ledger{
		Store:  s,
		Issuer: "https://auth.example.com",
		Now:    clock,
	}

	// Emit a full lifecycle of events.
	secretQuery := "client_id=c1&code_challenge=secret_pkce&state=raw_state_secret"
	if err := l.Begin(ctx, "int-1", "sess-1", "proof-1", secretQuery, now); err != nil {
		t.Fatalf("Begin: %v", err)
	}
	ok, err := l.Approve(ctx, "grant-1", "sess-1", []byte(`{"raw_token":"secret_payload"}`), "int-1")
	if err != nil || !ok {
		t.Fatalf("Approve: ok=%v err=%v", ok, err)
	}
	ok, err = l.Publish(ctx, "grant-1", "sess-1", "tok-hash-1")
	if err != nil || !ok {
		t.Fatalf("Publish: ok=%v err=%v", ok, err)
	}
	if err := l.RevokeToken(ctx, "tok-hash-1", func(ax.Grant) bool { return true }); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	// Reuse code triggers EventCodeReused.
	ok, err = l.Publish(ctx, "grant-1", "sess-1", "tok-hash-2")
	if err != nil || ok {
		t.Fatalf("Publish reuse: ok=%v err=%v", ok, err)
	}
	// Deny a second interaction.
	if err := l.Begin(ctx, "int-2", "sess-2", "proof-2", secretQuery, now); err != nil {
		t.Fatalf("Begin 2: %v", err)
	}
	if _, err := l.Deny(ctx, "int-2", "sess-2", "proof-2", "https://app.example.com/cb", "st2"); err != nil {
		t.Fatalf("Deny: %v", err)
	}
	// Revoke an active grant & disable client.
	if err := l.Begin(ctx, "int-3", "sess-3a", "proof-3a", secretQuery, now); err != nil {
		t.Fatalf("Begin 3: %v", err)
	}
	if ok, err := l.Approve(ctx, "grant-2", "sess-3a", []byte(`{}`), "int-3"); err != nil || !ok {
		t.Fatalf("Approve grant-2: ok=%v err=%v", ok, err)
	}
	if _, err := l.SaveClient(ctx, ax.Client{GrantTypes: []ax.GrantType{ax.GrantTypeAuthorizationCode},
		ID:           "c1",
		Enabled:      false,
		RedirectURIs: []string{"https://app.example.com/cb"},
		Scopes:       []string{"openid"},
		Audiences:    []string{"api"},
	}); err != nil {
		t.Fatalf("SaveClient: %v", err)
	}
	if err := l.RevokeGrant(ctx, "grant-2"); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}
	// Logout pending + ended.
	if err := l.BeginLogoutConfirm(ctx, "lc-1", "sess-3", "sub-3", "br-3", "pf-3", "c1", "", "", now); err != nil {
		t.Fatalf("BeginLogoutConfirm: %v", err)
	}
	if _, err := l.ConfirmLogout(ctx, "lc-1", "sess-3", "br-3", "pf-3", now); err != nil {
		t.Fatalf("ConfirmLogout: %v", err)
	}
	if err := l.CompleteLogout(ctx, "sess-3", now); err != nil {
		t.Fatalf("CompleteLogout: %v", err)
	}

	oldest, hasOldest, err := l.OutboxOldest(ctx)
	if err != nil || !hasOldest || !oldest.Equal(now) {
		t.Fatalf("OutboxOldest = (%v, %v, %v), want (%v, true, nil)", oldest, hasOldest, err, now)
	}

	// Simulate consumer failure on the 3rd event, verify head does not advance and ID is preserved on retry.
	var seen []ax.Event
	var failedID string
	failOnce := true
	n, err := l.DeliverEvents(ctx, 100, func(_ context.Context, evt ax.Event) error {
		if len(seen) == 2 && failOnce {
			failOnce = false
			failedID = evt.ID
			return errors.New("downstream unavailable")
		}
		seen = append(seen, evt)
		return nil
	})
	if err == nil || n != 2 {
		t.Fatalf("DeliverEvents with failure = (%d, %v), want (2, error)", n, err)
	}

	// Recover consumer and drain the remaining events.
	n2, err := l.DeliverEvents(ctx, 100, func(_ context.Context, evt ax.Event) error {
		seen = append(seen, evt)
		return nil
	})
	if err != nil {
		t.Fatalf("DeliverEvents recovery: %v", err)
	}
	if n2 == 0 || seen[2].ID != failedID {
		t.Fatalf("expected retried event to keep ID %q, got %q (n2=%d)", failedID, seen[2].ID, n2)
	}

	wantKinds := []string{
		ax.EventInteractionStarted,
		ax.EventGrantApproved,
		ax.EventCodeExchanged,
		ax.EventTokenRevoked,
		ax.EventCodeReused,
		ax.EventInteractionStarted,
		ax.EventGrantDenied,
		ax.EventInteractionStarted,
		ax.EventGrantApproved,
		ax.EventClientDisabled,
		ax.EventGrantRevoked,
		ax.EventSessionLogoutPending,
		ax.EventSessionEnded,
	}
	if len(seen) != len(wantKinds) {
		t.Fatalf("delivered %d events, want %d", len(seen), len(wantKinds))
	}
	for i, evt := range seen {
		if evt.Kind != wantKinds[i] {
			t.Errorf("event[%d].Kind = %q, want %q", i, evt.Kind, wantKinds[i])
		}
		if evt.Issuer != l.Issuer || evt.ID == "" || evt.Reference == "" {
			t.Errorf("event[%d] missing metadata: %+v", i, evt)
		}
		// A23: never leak raw query, PKCE, or payload secrets in events.
		for _, forbidden := range []string{"secret_pkce", "raw_state_secret", "secret_payload", "proof-"} {
			if strings.Contains(evt.Reference, forbidden) || strings.Contains(evt.Kind, forbidden) {
				t.Errorf("event[%d] leaked %q: %+v", i, forbidden, evt)
			}
		}
	}

	// Outbox must now be empty.
	_, hasOldest, err = l.OutboxOldest(ctx)
	if err != nil || hasOldest {
		t.Fatalf("OutboxOldest after drain = (%v, %v), want (false, nil)", hasOldest, err)
	}
}

func TestClockBoundariesAndConfirmationCleanup(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	l := ledger.Ledger{
		Store: memory.New(),
		Now:   func() time.Time { return now },
	}

	// 1. Pending interaction expires at exactly +10m (A26).
	if err := l.Begin(ctx, "p1", "s1", "pf1", "q=1", now); err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if err := l.Store.Update(ctx, func(tx ax.Tx) error {
		v, err := tx.Interaction(ctx, "p1")
		if err != nil {
			return err
		}
		v.Consent.Confirmation = &model.Confirmation{SessionRef: "s1"}
		return tx.PutInteraction(ctx, v)
	}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(10*time.Minute - time.Nanosecond)
	if q, _, err := l.Pending(ctx, "p1", "s1", "pf1"); err != nil || q != "q=1" {
		t.Fatalf("Pending at expires-1ns = (%q, %v), want valid", q, err)
	}
	now = now.Add(time.Nanosecond) // exactly +10m
	if q, _, err := l.Pending(ctx, "p1", "s1", "pf1"); err != nil || q != "" {
		t.Fatalf("Pending at exact expiry = (%q, %v), want expired", q, err)
	}

	// Cleanup at exact expiry removes the interaction and its embedded confirmation together.
	removed, err := l.Cleanup(ctx, 10)
	if err != nil || removed != 1 {
		t.Fatalf("Cleanup = (%d, %v), want (1, nil)", removed, err)
	}
	if err := l.Store.View(ctx, func(r ax.Reader) error { _, err := r.Interaction(ctx, "p1"); return err }); !errors.Is(err, ax.ErrNotFound) {
		t.Fatalf("expected confirmation deleted by Cleanup, got err=%v", err)
	}

	// 2. Grant code expires at +1m and token expires at +599s.
	base := now
	if err := l.Begin(ctx, "p2", "s2", "pf2", "q=2", base); err != nil {
		t.Fatalf("Begin p2: %v", err)
	}
	if ok, err := l.Approve(ctx, "g2", "s2", []byte(`{}`), "p2"); err != nil || !ok {
		t.Fatalf("Approve g2: ok=%v err=%v", ok, err)
	}
	now = base.Add(time.Minute - time.Nanosecond)
	if g, _, err := l.CodeGrant(ctx, "g2"); err != nil || g.SessionRef != "s2" {
		t.Fatalf("Code at expires-1ns = (%q, %v), want valid", g.SessionRef, err)
	}
	if ok, err := l.Publish(ctx, "g2", "s2", "tok2"); err != nil || !ok {
		t.Fatalf("Publish tok2: ok=%v err=%v", ok, err)
	}
	tokIssuedAt := now
	now = base.Add(time.Minute)
	if g, _, err := l.CodeGrant(ctx, "g2"); err != nil || g.SessionRef != "" {
		t.Fatalf("Code at exact expiry = (%q, %v), want expired", g.SessionRef, err)
	}

	now = tokIssuedAt.Add(599*time.Second - time.Nanosecond)
	if token, err := l.InspectAccessToken(ctx, "tok2"); err != nil || token.SessionRef != "s2" {
		t.Fatalf("InspectAccessToken at expires-1ns = (%q, %v), want valid", token.SessionRef, err)
	}
	now = tokIssuedAt.Add(599 * time.Second)
	if token, err := l.InspectAccessToken(ctx, "tok2"); err != nil || token.SessionRef != "" {
		t.Fatalf("InspectAccessToken at exact expiry = (%q, %v), want expired", token.SessionRef, err)
	}

	// 3. LoginState expires at exactly +10m.
	client := registerTestClient(t, l, "c1", ax.GrantTypeAuthorizationCode)
	loginStart := now
	if err := l.BeginLogin(ctx, "l1", "br1", client, "api", "q=1", false, nil, loginStart); err != nil {
		t.Fatalf("BeginLogin: %v", err)
	}
	now = loginStart.Add(10*time.Minute - time.Nanosecond)
	if _, ok, err := l.PeekLogin(ctx, "l1", "br1"); err != nil || !ok {
		t.Fatalf("PeekLogin at expires-1ns = (%v, %v), want true", ok, err)
	}
	now = loginStart.Add(10 * time.Minute)
	if _, ok, err := l.PeekLogin(ctx, "l1", "br1"); err != nil || ok {
		t.Fatalf("PeekLogin at exact expiry = (%v, %v), want false", ok, err)
	}
}

func TestCommittedReconciliation(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	l := ledger.Ledger{Store: memory.New(), Now: func() time.Time { return now }}

	if _, err := l.Committed(ctx, "unknown", "x"); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("unknown kind err = %v, want ErrDenied", err)
	}
	if _, err := l.Committed(ctx, "grant", ""); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("empty ref err = %v, want ErrDenied", err)
	}

	for _, kind := range []string{"grant", "token", "revoke_session", "logout_pending"} {
		ok, err := l.Committed(ctx, kind, "missing")
		if err != nil || ok {
			t.Fatalf("Committed(%q, missing) = (%v, %v), want (false, nil)", kind, ok, err)
		}
	}

	_ = l.Begin(ctx, "i1", "s1", "p1", "q=1", now)
	_, _ = l.Approve(ctx, "g1", "s1", []byte(`{}`), "i1")
	_, _ = l.Publish(ctx, "g1", "s1", "t1")
	_ = l.BeginLogoutConfirm(ctx, "lc1", "s2", "sub2", "br2", "pf2", "c1", "", "", now)
	_, _ = l.ConfirmLogout(ctx, "lc1", "s2", "br2", "pf2", now)

	for _, tc := range []struct {
		kind, ref string
	}{
		{"grant", "g1"},
		{"token", "t1"},
		{"revoke_session", "s2"},
		{"logout_pending", "s2"},
	} {
		ok, err := l.Committed(ctx, tc.kind, tc.ref)
		if err != nil || !ok {
			t.Fatalf("Committed(%q, %q) = (%v, %v), want (true, nil)", tc.kind, tc.ref, ok, err)
		}
	}
}

type writeCountingStore struct {
	ax.Store
	writes atomic.Int64
	getErr error
}

func (w *writeCountingStore) View(c context.Context, fn func(ax.Reader) error) error {
	if w.getErr != nil {
		return w.getErr
	}
	return w.Store.View(c, fn)
}
func (w *writeCountingStore) Update(c context.Context, fn func(ax.Tx) error) error {
	w.writes.Add(1)
	return w.Store.Update(c, fn)
}

func TestReadyAndReadyHandler(t *testing.T) {
	ws := &writeCountingStore{Store: memory.New()}

	// Healthy 200 with zero write side effects.
	h := ax.ReadyHandler(ws, func(context.Context) error { return nil })
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != `{"status":"ok"}` {
		t.Fatalf("healthy probe = (%d, %q)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	if ws.writes.Load() != 0 {
		t.Fatalf("Ready performed %d write/tx calls, want 0", ws.writes.Load())
	}

	// Non-GET/HEAD returns 405.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/readyz", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST probe status = %d, want 405", rec.Code)
	}

	// Store failure returns sanitized 503 without leaking internal error.
	ws.getErr = errors.New("postgres://secret:pass@db:5432 connection refused")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable || rec.Body.String() != `{"status":"unavailable"}` {
		t.Fatalf("failing store probe = (%d, %q)", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "postgres") {
		t.Fatal("503 response leaked internal error string")
	}

	// Host check failure (e.g. signing key unavailable) also returns 503.
	ws.getErr = nil
	hFail := ax.ReadyHandler(ws, func(context.Context) error {
		return errors.New("kms key ring locked")
	})
	rec = httptest.NewRecorder()
	hFail.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable || rec.Body.String() != `{"status":"unavailable"}` {
		t.Fatalf("failing check probe = (%d, %q)", rec.Code, rec.Body.String())
	}
}

func TestAdminLogoutHandoff(t *testing.T) {
	ctx := t.Context()
	l := ledger.Ledger{Store: memory.New()}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(l.BeginLogoutConfirm(ctx, "confirm", "active", "alice", "browser", "proof", "web", "", "", time.Now()))
	check(l.RevokeSession(ctx, "active"))
	check(l.RevokeSession(ctx, "active"))
	if _, err := l.ConfirmLogout(ctx, "confirm", "active", "browser", "proof", time.Now()); !ax.IsDenied(err) {
		t.Fatal("accepted stale browser confirmation after administrative logout", err)
	}
	pending, err := l.LogoutPending(ctx, "active")
	check(err)
	if !pending {
		t.Error("administrative logout missing from handoff inventory")
	}
	calls := 0
	end := func(context.Context, ax.SessionRef) error {
		calls++
		if calls == 1 {
			return context.DeadlineExceeded
		}
		return nil
	}
	if err := l.RetryLogout(ctx, "active", end); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	var events []string
	drain := func() {
		_, err := l.DeliverEvents(ctx, 10, func(_ context.Context, e ax.Event) error {
			events = append(events, e.Kind)
			return nil
		})
		check(err)
	}
	drain()
	if len(events) != 1 || events[0] != ax.EventSessionLogoutPending {
		t.Error("reported completion before the host ended the session", events)
	}
	restarted := ledger.Ledger{Store: l.Store}
	_, err = restarted.RetryLogouts(ctx, 10, end)
	check(err)
	drain()
	if calls != 2 || len(events) != 2 || events[1] != ax.EventSessionEnded {
		t.Error("unexpected completion after restart", calls, events)
	}
	check(restarted.CompleteLogout(ctx, "active", time.Now()))
	drain()
	if len(events) != 2 {
		t.Error("duplicate completion acknowledgement emitted an event", events)
	}
}

func TestLegacyLogoutMarker(t *testing.T) {
	ctx := t.Context()
	l := ledger.Ledger{Store: memory.New()}
	// RC.1 administrative logout has a barrier and a work marker but
	// already emitted its completion event before the host ran.
	for _, key := range []string{"f/legacy", "logout/legacy"} {
		if err := setValue(ctx, l.Store, key, []byte("true")); err != nil {
			t.Fatal(err)
		}
	}
	if pending, err := l.LogoutPending(ctx, "legacy"); err != nil || !pending {
		t.Fatal("legacy job missing", err)
	}
	calls := 0
	for range 2 {
		if err := l.RetryLogout(ctx, "legacy", func(context.Context, ax.SessionRef) error { calls++; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 1 {
		t.Fatal("host terminations", calls)
	}
	if blocked, err := l.Committed(ctx, "revoke_session", "legacy"); err != nil || !blocked {
		t.Fatal("barrier lost", err)
	}
	if _, found, err := l.OutboxOldest(ctx); err != nil || found {
		t.Fatal("legacy event emitted twice", err)
	}
}
