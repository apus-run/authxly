package authxly_test

import (
	"context"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/storage/memory"
)

func BenchmarkLedger(b *testing.B) {
	c := b.Context()
	b.Run("issue", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			l := ledger.Ledger{Store: memory.New()}
			if err := l.Begin(c, "request", "ref", "proof", "query", time.Now()); err != nil {
				b.Fatal(err)
			}
			if ok, e := l.Approve(c, "grant", "ref", []byte("test"), "request"); !ok || e != nil {
				b.Fatal(e)
			}
			if ok, e := l.Publish(c, "grant", "ref", "digest"); !ok || e != nil {
				b.Fatal(e)
			}
		}
	})
	s := memory.New()
	if e := ax.Checkpoint(c, s, "", "pin"); e != nil {
		b.Fatal(e)
	}
	used := func(ax.Tx) error { return nil }
	if e := ax.UpdateOnce(c, s, "job", used); e != nil {
		b.Fatal(e)
	}
	b.Run("duplicate", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if e := ax.UpdateOnce(c, s, "job", used); e != nil {
				b.Fatal(e)
			}
		}
	})
	b.Run("ready", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if e := ax.Ready(c, s, "pin"); e != nil {
				b.Fatal(e)
			}
		}
	})
}

func BenchmarkPolicy(b *testing.B) {
	allow := ax.PolicyFunc(func(context.Context, ax.Access) (bool, error) { return true, nil })
	a := ax.Access{Subject: "alice", ClientID: "web", Audience: "api", Scopes: []string{"openid", "profile"}}
	c := b.Context()
	b.ReportAllocs()
	for b.Loop() {
		if e := ax.Check(c, allow, a); e != nil {
			b.Fatal(e)
		}
	}
}

// BenchmarkAccessLineage isolates active access-token inspection from HTTP,
// policy and signing. Each extra hop rechecks one full owner binding.
func BenchmarkAccessLineage(b *testing.B) {
	ctx := b.Context()
	now := time.Unix(1800000000, 0)
	book := ledger.Ledger{Store: memory.New(), Issuer: "https://op.example", Now: func() time.Time { return now }}
	const callback = "https://app.example/cb"
	_, err := book.SaveClient(ctx, ax.Client{
		ID: "app", Enabled: true, RedirectURIs: []string{callback},
		GrantTypes: []ax.GrantType{ax.GrantTypeAuthorizationCode, ax.GrantTypeTokenExchange},
		Scopes:     []string{"read"}, Audiences: []string{"api"},
	})
	if err != nil {
		b.Fatal(err)
	}
	access := ax.Access{Subject: "alice", ClientID: "app", Audience: "api", Scopes: []string{"read"}}
	if ok, err := book.ApproveSilent(ctx, "code", "sid", nil, access, callback); err != nil || !ok {
		b.Fatal(err)
	}
	if ok, err := book.Publish(ctx, "code", "sid", "root"); err != nil || !ok {
		b.Fatal(err)
	}
	hash := "root"
	for _, name := range []string{"root", "one", "two", "three"} {
		if name != "root" {
			issued, err := book.PublishExchange(ctx, ledger.ExchangeIssue{
				GrantID: ax.GrantID("grant-" + name), SubjectTokenHash: hash, AccessHash: name,
				Subject: "alice", ClientID: "app", SessionRef: "sid", Audience: "api", Scopes: access.Scopes, TTL: time.Hour,
			})
			if err != nil || !issued.Issued {
				b.Fatal(err)
			}
			hash = name
		}
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if tok, err := book.InspectAccessToken(ctx, hash); err != nil || tok.ID == "" {
					b.Fatal(err)
				}
			}
		})
	}
}
