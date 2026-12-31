package fosite

import (
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/storage/kv"
)

// The second pool never shares a process-local cache with the first.
func TestRevokeAcrossPools(t *testing.T) {
	db := setup(t)
	peer := dbopen()
	defer peer.Close()
	ns := random()
	l := ledger.Ledger{Store: kv.Namespace(pgStore(db), ns)}
	b := ledger.Ledger{Store: kv.Namespace(pgStore(peer), ns)}
	c := t.Context()
	must(l.Begin(c, "interaction", "ref", "proof", "query", time.Now()))
	ok, e := l.Approve(c, "code", "ref", []byte("owner"), "interaction")
	must(e)
	if !ok {
		t.Fatal("approve")
	}
	ok, e = l.Publish(c, "code", "ref", "token")
	must(e)
	if !ok {
		t.Fatal("publish")
	}
	checkLive := func(want bool) {
		t.Helper()
		v, e := b.InspectAccessToken(c, "token")
		must(e)
		if (v.ID != "") != want {
			t.Fatal("unexpected visibility")
		}
	}
	checkLive(true)
	must(l.RevokeToken(c, "token", func(g ax.Grant) bool { return g.SessionRef == "ref" }))
	checkLive(false)
}
