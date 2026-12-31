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

func TestPARConfigLifetimeBounds(t *testing.T) {
	var nilCfg *ax.PARConfig
	if got := nilCfg.Lifetime(); got != 60*time.Second {
		t.Fatalf("nil PARConfig.Lifetime = %v, want 60s", got)
	}
	if got := (&ax.PARConfig{TTL: 90 * time.Second}).Lifetime(); got != 90*time.Second {
		t.Fatalf("PARConfig.Lifetime(90s) = %v, want 90s", got)
	}
	if got := (&ax.PARConfig{TTL: time.Hour}).Lifetime(); got != 10*time.Minute {
		t.Fatalf("PARConfig.Lifetime(1h) = %v, want 10m cap", got)
	}
}

func TestPARLifecycleClientBindingAndSingleUse(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 13, 0, 0, 0, time.UTC)
	l := ledger.Ledger{
		Store:  memory.New(),
		Issuer: "https://" + "id.example.org",
		Now:    func() time.Time { return now },
	}

	// Enabled client succeeds; disabled client fails closed.
	web := registerTestClient(t, l, "web-1", ax.GrantTypeAuthorizationCode)
	other := registerTestClient(t, l, "other-client", ax.GrantTypeAuthorizationCode)
	disabled := registerTestClient(t, l, "web-disabled", ax.GrantTypeAuthorizationCode)
	disabled.Enabled = false
	disabled, err := l.SaveClient(ctx, disabled)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.PushAuthRequest(ctx, "par-dis", disabled, "client_id=web-disabled", time.Minute); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("expected ErrDenied for disabled client, got %v", err)
	}

	exp, err := l.PushAuthRequest(ctx, "par-1", web, "client_id=web-1&scope=openid&state=s1", 60*time.Second)
	if err != nil || !exp.Equal(now.Add(60*time.Second)) {
		t.Fatalf("PushAuthRequest failed: exp=%v err=%v", exp, err)
	}

	// Wrong client cannot consume or burn another client's request_uri.
	if q, ok, err := l.ConsumeAuthRequest(ctx, "par-1", other); err != nil || ok || q != "" {
		t.Fatalf("wrong client must not consume PAR: q=%q ok=%v err=%v", q, ok, err)
	}

	// Right client consumes it once.
	q, ok, err := l.ConsumeAuthRequest(ctx, "par-1", web)
	if err != nil || !ok || q != "client_id=web-1&scope=openid&state=s1" {
		t.Fatalf("ConsumeAuthRequest failed: q=%q ok=%v err=%v", q, ok, err)
	}

	// Replay is strictly rejected (single-use).
	if q2, ok2, err := l.ConsumeAuthRequest(ctx, "par-1", web); err != nil || ok2 || q2 != "" {
		t.Fatalf("replayed PAR must fail: q=%q ok=%v err=%v", q2, ok2, err)
	}

	// A26 exact expiration boundary: at now == expires_at, PAR is expired.
	if _, err := l.PushAuthRequest(ctx, "par-2", web, "client_id=web-1&state=s2", 60*time.Second); err != nil {
		t.Fatalf("PushAuthRequest 2: %v", err)
	}
	now = now.Add(60 * time.Second)
	if q, ok, err := l.ConsumeAuthRequest(ctx, "par-2", web); err != nil || ok || q != "" {
		t.Fatalf("expected PAR expired at exact boundary, q=%q ok=%v err=%v", q, ok, err)
	}

	// Cleanup reclaims expired PAR records.
	if _, err := l.PushAuthRequest(ctx, "par-3", web, "client_id=web-1&state=s3", 30*time.Second); err != nil {
		t.Fatalf("PushAuthRequest 3: %v", err)
	}
	now = now.Add(31 * time.Second)
	removed, err := l.Cleanup(ctx, 100)
	if err != nil || removed == 0 {
		t.Fatalf("Cleanup should reclaim expired PAR: removed=%d err=%v", removed, err)
	}
}

func TestPARCommitUnknown(t *testing.T) {
	ctx := t.Context()
	l := ledger.Ledger{Store: memory.New()}
	client := registerTestClient(t, l, "app", ax.GrantTypeAuthorizationCode)
	if _, err := l.PushAuthRequest(ctx, "par", client, "q", time.Minute); err != nil {
		t.Fatal(err)
	}
	uncertain := ledger.Ledger{Store: &commitFailStore{Store: l.Store, commitOK: true, commitErr: ax.ErrDenied}}
	q, ok, err := uncertain.ConsumeAuthRequest(ctx, "par", client)
	if !errors.Is(err, ax.ErrCommitUnknown) || ax.IsDenied(err) || ok || q != "" {
		t.Fatal("ambiguous consumption released a request or lost the commit error", err)
	}
	if _, ok, err := l.ConsumeAuthRequest(ctx, "par", client); err != nil || ok {
		t.Fatal("consumed request was replayed", err)
	}
}
