// Compiled only against the v0.8.0 tag and its original host fixtures.
package consumer

import (
	"encoding/json"
	"os"
	"testing"

	galadb "github.com/apus-run/gala/components/db"
	"gorm.io/driver/sqlite"

	ax "github.com/apus-run/authxly"
	db "github.com/apus-run/authxly/storage/db"
)

func TestRollback08(t *testing.T) {
	ctx := t.Context()
	p, err := galadb.NewDB(sqlite.Open("old.db"))
	check(t, err)
	defer p.Close()
	s := db.New(p)
	check(t, ax.Ready(ctx, s, "new-frozen"))
	data, err := os.ReadFile("state.json")
	check(t, err)
	var state handoff
	check(t, json.Unmarshal(data, &state))
	l := ax.Ledger{Store: s, Issuer: issuer}
	h := newHost(t, l, state, "alice")
	h.active(t, state.Old, false)
	h.active(t, state.New, false)
	verifySessions(t, l, false)
	resumeLogout(t, l, "active", "")
	verifyCompletion(t, l)
	check(t, ax.UpdateOnce(ctx, s, state.EventID, func(ax.Tx) error { return ax.ErrConflict }))
	h.session = "fresh"
	h.active(t, h.issue(t), true)
}
