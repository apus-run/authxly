// Compiled only with the v0.10.0 host and its pinned modules.
package consumer

import (
	"context"
	"testing"

	ax "github.com/apus-run/authxly"
	db "github.com/apus-run/authxly/storage/db"
	galadb "github.com/apus-run/gala/components/db"
)

func openPrevious(t *testing.T, p galadb.Provider) *db.Store {
	s, err := db.New(p)
	check(t, err)
	return s
}

func ordered(a *ax.Admin) func(context.Context, int, ax.Deliver) (int, error) {
	return a.Outbox().DeliverOrdered
}

func countEnd(n *int) ax.EndSession {
	return func(context.Context, ax.SessionRef) error { (*n)++; return nil }
}
