package authxly_test

import (
	"errors"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/storage/memory"
	"github.com/apus-run/authxly/storetest"
)

func exchangeTarget(hash, src, actor string) ledger.ExchangeIssue {
	return ledger.ExchangeIssue{SubjectTokenHash: src, ActorTokenHash: actor, GrantID: ax.GrantID("g-" + hash), AccessHash: hash, Subject: "alice", SessionRef: "sid", ClientID: "target", Scopes: []string{"read"}, Audience: "api", TTL: time.Hour}
}

func TestExchangeLineage(t *testing.T) {
	for _, mode := range []string{"expiry", "parent", "token", "family", "reuse", "intermediate", "epoch"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			now := time.Unix(1800000000, 0)
			l := ledger.Ledger{Store: memory.New(), Issuer: "https://op.test", Now: func() time.Time { return now }}
			registerTestClient(t, l, "target", ax.GrantTypeTokenExchange)
			registerTestClient(t, l, "origin", ax.GrantTypeAuthorizationCode, ax.GrantTypeRefreshToken)
			a := ax.Access{Subject: "alice", ClientID: "origin", Audience: "api", Scopes: []string{"read", "case.read"}}
			if ok, err := l.ApproveSilent(ctx, "root", "sid", nil, a, "https://app.example/callback"); err != nil || !ok {
				t.Fatal(ok, err)
			}
			if ok, err := l.PublishWithRefresh(ctx, ledger.RefreshIssue{GrantID: "root", SessionRef: "sid", FamilyID: "f", AccessHash: "access", RefreshHash: "rt", TTL: time.Hour}); err != nil || !ok {
				t.Fatal(ok, err)
			}
			if _, ok, err := l.RotateRefresh(ctx, ledger.Rotation{ClientID: "origin", AccessHash: "narrow", RefreshHash: "rt", NextRefreshHash: "next", Scopes: []string{"read"}, TTL: time.Hour}); err != nil || !ok {
				t.Fatal(ok, err)
			}
			now = now.Add(539 * time.Second)
			bad := exchangeTarget("bad", "narrow", "")
			bad.Scopes = []string{"case.read"}
			if v, e := l.PublishExchange(ctx, bad); !errors.Is(e, ax.ErrDenied) || v.Issued {
				t.Fatal("scope expansion", v, e)
			}
			issueSource(t, l, "s2", "agent", "actor1")
			issueSource(t, l, "s3", "broker", "actor2")
			for _, in := range []ledger.ExchangeIssue{exchangeTarget("one", "narrow", "actor1"), exchangeTarget("two", "one", "actor2"), exchangeTarget("three", "two", "")} {
				v, e := l.PublishExchange(ctx, in)
				if e != nil || !v.Issued || !v.ExpiresAt.Equal(now.Add(time.Minute)) {
					t.Fatal(v, e)
				}
			}
			if v, e := l.PublishExchange(ctx, exchangeTarget("four", "three", "")); !errors.Is(e, ax.ErrDenied) || v.Issued {
				t.Fatal("depth", v, e)
			}
			tok, err := l.InspectAccessToken(ctx, "two")
			if err != nil || tok.Parent.Depth != 2 || tok.Act == nil || tok.Act.Subject != "broker" || tok.Act.Act == nil || tok.Act.Act.Subject != "agent" {
				t.Fatal(tok, err)
			}
			if err = l.RevokeGrant(ctx, "grant-actor1"); err != nil {
				t.Fatal(err)
			}
			if v, e := l.InspectAccessToken(ctx, "three"); e != nil || v.ID == "" {
				t.Fatal("actor is not a second parent", e)
			}
			switch mode {
			case "expiry":
				now = now.Add(time.Minute)
			case "parent":
				err = l.RevokeGrant(ctx, "root")
			case "token":
				err = l.RevokeToken(ctx, "narrow", func(ax.Grant) bool { return true })
			case "family":
				err = l.RevokeFamily(ctx, "f")
			case "reuse":
				_, _, err = l.RotateRefresh(ctx, ledger.Rotation{ClientID: "origin", RefreshHash: "rt", NextRefreshHash: "rt3", AccessHash: "at3", TTL: time.Hour})
			case "intermediate":
				err = l.RevokeGrant(ctx, "g-two")
			case "epoch":
				admin, _ := ax.NewAdmin(l.Issuer, l.Store)
				err = admin.RevokeClientGrants(ctx, "origin")
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{"one", "two", "three"} {
				v, e := l.InspectAccessToken(ctx, key)
				if e != nil || (v.ID != "") != (mode == "intermediate" && key == "one") {
					t.Fatalf("after %s: %s=%s err=%v", mode, key, v.ID, e)
				}
			}
		})
	}
}

func TestExchangeRechecksOnRetry(t *testing.T) {
	for _, key := range []string{"src", "actor"} {
		t.Run(key, func(t *testing.T) {
			ctx := t.Context()
			l := ledger.Ledger{Store: memory.New()}
			registerTestClient(t, l, "target", ax.GrantTypeTokenExchange)
			issueSource(t, l, "sid", "alice", "src")
			issueSource(t, l, "s2", "bob", "actor")
			other := l
			other.Store = storetest.RetryOnce(l.Store, func() error { return l.RevokeToken(ctx, key, func(ax.Grant) bool { return true }) })
			v, err := other.PublishExchange(ctx, exchangeTarget("new", "src", "actor"))
			if err != nil || v != (ledger.ExchangeResult{}) {
				t.Fatal(v, err)
			}
			if ok, err := l.Committed(ctx, "token", "new"); ok || err != nil {
				t.Fatal("discarded candidate committed", err)
			}
		})
	}
}

func TestExchangeConcurrentRevocation(t *testing.T) {
	for range 12 {
		l := ledger.Ledger{Store: memory.New()}
		registerTestClient(t, l, "target", ax.GrantTypeTokenExchange)
		issueSource(t, l, "sid", "alice", "src")
		ctx := t.Context()
		start := make(chan struct{})
		results := make(chan error, 2)
		go func() { <-start; _, err := l.PublishExchange(ctx, exchangeTarget("child", "src", "")); results <- err }()
		go func() { <-start; results <- l.RevokeGrant(ctx, "grant-src") }()
		close(start)
		for range 2 {
			if err := <-results; err != nil {
				t.Error(err)
			}
		}
		if tok, err := l.InspectAccessToken(ctx, "child"); err != nil || tok.ID != "" {
			t.Fatal("active child after concurrent revocation", err)
		}
	}
}
