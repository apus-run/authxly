package authxly_test

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/exchangegate"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/storage/memory"
)

func TestExchangeRevalidatesAfterWaiting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := ledger.Ledger{Store: memory.New(), Issuer: "https://op.test"}
		registerTestClient(t, l, "target", ax.GrantTypeTokenExchange)
		issueSource(t, l, "sid", "alice", "src")
		c := t.Context()
		a, err := ax.NewAdmin(l.Issuer, l.Store)
		if err != nil {
			t.Fatal(err)
		}
		stop := make(chan struct{})
		held := make(chan error, 1)
		go func() {
			held <- l.Store.Update(exchangegate.WithSubject(c, "alice"), func(ax.Tx) error { <-stop; return nil })
		}()
		synctest.Wait()
		target := exchangeTarget("child", "src", "")
		deadline, cancel := context.WithTimeout(c, time.Millisecond)
		defer cancel()
		if v, err := l.PublishExchange(deadline, target); !errors.Is(err, context.DeadlineExceeded) || v.Issued {
			t.Fatal(v, err)
		}
		result := make(chan error, 1)
		go func() {
			v, err := l.PublishExchange(c, target)
			if v.Issued {
				t.Error("issued after revocation")
			}
			result <- err
		}()
		synctest.Wait()
		if len(result) != 0 {
			t.Fatal("skipped admission")
		}
		if err := l.RevokeGrant(c, "grant-src"); err != nil {
			t.Fatal(err)
		}
		before, err := a.Outbox().Status(c)
		if err != nil {
			t.Fatal(err)
		}
		close(stop)
		if err := <-held; err != nil {
			t.Fatal(err)
		}
		if err := <-result; err != nil {
			t.Fatal(err)
		}
		after, err := a.Outbox().Status(c)
		if err != nil || before.Pending != after.Pending {
			t.Fatal("unexpected event", err)
		}
		if err := l.Store.View(c, func(r ax.Reader) error {
			_, ge := r.Grant(c, target.GrantID)
			_, te := r.Token(c, "child")
			if !errors.Is(ge, ax.ErrNotFound) || !errors.Is(te, ax.ErrNotFound) {
				t.Error(ge, te)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})
}
