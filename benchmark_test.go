package authxly_test

import (
	"context"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/memory"
)

func BenchmarkLedger(b *testing.B) {
	c := b.Context()
	b.Run("issue", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			l := ax.Ledger{Store: memory.New()}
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
