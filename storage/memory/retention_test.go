package memory

import (
	"context"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
)

// Look below the domain adapter after draining the queues. A read through
// Ledger would hide expired records and miss orphaned secondary indexes.
func TestRetentionInventory(t *testing.T) {
	ctx := t.Context()
	s := New()
	now := time.Unix(1800000000, 0).UTC()
	l := ledger.Ledger{Store: s, Issuer: "https://op.example", Now: func() time.Time { return now }}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	yes := func(ok bool, err error) {
		t.Helper()
		check(err)
		if !ok {
			t.Fatal("operation rejected")
		}
	}
	_, err := l.SaveClient(ctx, ax.Client{ID: "web", Enabled: true, Scopes: []string{"read"}, Audiences: []string{"api"},
		RedirectURIs: []string{"https://web.example/cb"}, GrantTypes: []ax.GrantType{ax.GrantTypeAuthorizationCode, ax.GrantTypeRefreshToken, ax.GrantTypeTokenExchange}})
	check(err)
	a := ax.Access{Subject: "alice", ClientID: "web", Audience: "api", Scopes: []string{"read"}}
	for _, ref := range []string{"stay", "leave"} {
		yes(l.ApproveSilent(ctx, ref, ref, nil, a, "https://web.example/cb"))
		yes(l.PublishWithRefresh(ctx, ledger.RefreshIssue{GrantID: ax.GrantID(ref), SessionRef: ax.SessionRef(ref), AccessHash: "at-" + ref, RefreshHash: "rt-" + ref, FamilyID: ax.FamilyID(ref), TTL: time.Hour}))
	}
	result, err := l.PublishExchange(ctx, ledger.ExchangeIssue{SubjectTokenHash: "at-stay", AccessHash: "child", GrantID: "child-grant", SessionRef: "stay", Subject: "alice", ClientID: "web", Audience: "api", Scopes: []string{"read"}, TTL: time.Minute})
	yes(result.Issued, err)
	check(l.RevokeGrant(ctx, "stay"))
	check(l.RevokeSession(ctx, "leave"))
	_, err = l.RetryLogouts(ctx, 10, func(context.Context, ax.SessionRef) error { return nil })
	check(err)
	_, err = l.DeliverLogoutJobs(ctx, 10, func(context.Context, ax.LogoutJob) error { return nil })
	check(err)
	_, err = l.DeliverEvents(ctx, 100, func(context.Context, ax.Event) error { return nil })
	check(err)
	now = now.Add(2 * time.Hour)
	for range 20 {
		_, err := l.Cleanup(ctx, 2)
		check(err)
	}
	for name, q := range s.partition("").Load().queues {
		if len(q.jobs) != 0 {
			t.Errorf("unconsumed jobs in %s", name)
		}
	}
	for _, part := range s.partition("").Load().data {
		for key := range part {
			switch key {
			case "client/web", "f/leave":
			default:
				t.Errorf("unexpected retained record %q", key)
			}
		}
	}
}
