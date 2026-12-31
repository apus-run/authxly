// Compiled only with the v0.9.0 host and its pinned modules.
package consumer

import (
	"context"
	"testing"

	ax "github.com/apus-run/authxly"
	db "github.com/apus-run/authxly/storage/db"
	galadb "github.com/apus-run/gala/components/db"
)

func openPrevious(t *testing.T, p galadb.Provider) *db.Store {
	return db.New(p)
}

func ordered(a *ax.Admin) func(context.Context, int, ax.Deliver) (int, error) {
	return a.DeliverOrdered
}

func countEnd(n *int) ax.EndSession {
	return func(context.Context, string) error { (*n)++; return nil }
}
