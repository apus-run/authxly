package recovery_test

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	galadb "github.com/apus-run/gala/components/db"
	galaredis "github.com/apus-run/gala/components/rdb"
	"gorm.io/driver/postgres"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/model"
	dbstore "github.com/apus-run/authxly/storage/db"
	redisstore "github.com/apus-run/authxly/storage/rdb"
)

// scripts/recovery.sh supplies only disposable loopback instances.
func TestRecovery(t *testing.T) {
	phase := os.Getenv("AX_RECOVERY_PHASE")
	if os.Getenv("AX_TEST") != "temporary" || (phase != "seed" && phase != "recover") {
		t.Fatal("use scripts/recovery.sh")
	}
	ctx := t.Context()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var s ax.Store
	switch os.Getenv("AX_RECOVERY_STORE") {
	case "postgres":
		if os.Getenv("PGHOST") != "127.0.0.1" || phase == "seed" && os.Getenv("PGPORT") != "55439" || phase == "recover" && os.Getenv("PGPORT") != "55440" {
			t.Fatal("unexpected PostgreSQL address")
		}
		p, err := galadb.NewDB(postgres.Open("sslmode=disable"))
		check(err)
		defer p.Close()
		sql, err := dbstore.New(p, dbstore.WithTable("promotion"))
		check(err)
		if phase == "seed" {
			check(sql.Migrate(ctx))
		}
		s = sql
	case "redis":
		addr := os.Getenv("AX_RECOVERY_ADDR")
		host, _, err := net.SplitHostPort(addr)
		if err != nil || host != "127.0.0.1" {
			t.Fatal("unexpected Redis address")
		}
		p, err := galaredis.New(&galaredis.Options{Addr: addr})
		check(err)
		defer p.Close()
		s, err = redisstore.New(p, redisstore.WithPrefix("recovery"))
		check(err)
	default:
		t.Fatal("unknown recovery store")
	}
	var err error
	// Pin protocol time so a slow build or promotion cannot expire the lease
	// before the old deadline has actually been checked.
	at := time.Unix(1800000000, 0)
	l := ledger.Ledger{Issuer: "https://recovery.example", Store: s, Now: func() time.Time { return at }}
	inspect := func(want bool) {
		t.Helper()
		tok, err := l.InspectAccessToken(ctx, "access")
		check(err)
		if (tok.ID != "") != want {
			t.Fatal("unexpected token state after transition")
		}
	}
	if phase == "seed" {

		_, err = l.SaveClient(ctx, ax.Client{ID: "web", Enabled: true, GrantTypes: []ax.GrantType{ax.GrantTypeAuthorizationCode}, RedirectURIs: []string{"https://rp.example/cb"}, Scopes: []string{"read"}, Audiences: []string{"api"}})
		check(err)
		ok, err := l.ApproveSilent(ctx, "grant", "session", nil, ax.Access{Subject: "user", ClientID: "web", Audience: "api", Scopes: []string{"read"}}, "https://rp.example/cb")
		check(err)
		if !ok {
			t.Fatal("approval failed")
		}
		ok, err = l.Publish(ctx, "grant", "session", "access")
		check(err)
		if !ok {
			t.Fatal("issuance failed")
		}
		inspect(true)
		check(l.RevokeGrant(ctx, "grant"))
		inspect(false)
		check(ax.Checkpoint(ctx, s, "", "frozen"))
		_, err = l.DeliverEvents(ctx, 1, func(c context.Context, e ax.Event) error {
			if e.Kind != ax.EventGrantApproved {
				return errors.New("unexpected event head")
			}
			check(ax.UpdateOnce(c, s, e.ID, func(tx ax.Tx) error {
				return tx.StateTx().Set(c, "effect/first", []byte(e.ID))
			}))
			// Simulate process loss after successful business commit, before ACK.
			os.Exit(42)
			return nil
		})
		t.Fatalf("expected consumer crash, got %v", err)
	}
	check(ax.Ready(ctx, s, "frozen"))
	if !errors.Is(ax.Ready(ctx, s, "old"), ax.ErrConflict) {
		t.Fatal("stale checkpoint accepted")
	}
	inspect(false)
	// Absence would also return inactive. Require the actual revocation and
	// the original credential-to-grant relationship on the recovered server.
	check(s.View(ctx, func(r ax.Reader) error {
		grant, err := r.Grant(ctx, "grant")
		if err != nil {
			return err
		}
		token, err := r.Token(ctx, "access")
		if err != nil {
			return err
		}
		if grant.ID != "grant" || !grant.RevokedAt.Equal(at) || grant.RevokeReason != ax.EventGrantRevoked ||
			token.GrantID != grant.ID || token.Kind != model.KindAccess || !token.ExpiresAt.After(at) {
			return errors.New("revocation or access binding lost")
		}
		return nil
	}))
	first, err := ax.Get(ctx, s, "effect/first")
	check(err)
	at = at.Add(30*time.Second - time.Nanosecond)
	n, err := l.DeliverEvents(ctx, 3, func(context.Context, ax.Event) error { return errors.New("premature delivery") })
	check(err)
	if n != 0 {
		t.Fatal("lease lost")
	}
	at = at.Add(time.Nanosecond)
	want := []string{ax.EventGrantApproved, ax.EventCodeExchanged, ax.EventGrantRevoked}
	seen := 0
	n, err = l.DeliverEvents(ctx, 4, func(c context.Context, e ax.Event) error {
		if seen >= len(want) || e.Kind != want[seen] {
			return errors.New("outbox sequence changed")
		}
		seen++
		if seen == 1 {
			if string(first) != e.ID {
				return errors.New("redelivery changed ID")
			}
			return ax.UpdateOnce(c, s, e.ID, func(ax.Tx) error { return errors.New("receipt lost") })
		}
		return nil
	})
	check(err)
	if n != len(want) || seen != n {
		t.Fatalf("delivered %d, callbacks %d", n, seen)
	}
	check(ax.Checkpoint(ctx, s, "frozen", "promoted"))
	check(ax.Ready(ctx, s, "promoted"))
	admin, err := ax.NewAdmin(l.Issuer, s)
	check(err)
	status, err := admin.Outbox().Status(ctx)
	check(err)
	if status != (ax.OutboxStatus{}) {
		t.Fatalf("outbox not empty: %+v", status)
	}
	t.Log("recovered store: revocation, checkpoint, lease, ordered replay and receipt verified")
}
