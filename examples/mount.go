// Package consumer demonstrates host assembly. Run migrations separately.
package consumer

import (
	"net/http"

	ax "github.com/apus-run/authxly"
	opimpl "github.com/apus-run/authxly/contrib/fosite"
	dbstore "github.com/apus-run/authxly/storage/db"
	"github.com/apus-run/authxly/storage/kv"
	galadb "github.com/apus-run/gala/components/db"
)

var _ ax.Store = (*dbstore.Store)(nil)

func Mount(mux *http.ServeMux, provider galadb.Provider, c opimpl.Config, login ax.Current, status ax.SessionStatus, policy ax.Policy) error {
	op, e := opimpl.New(c, ax.Dependencies{
		Store: kv.Namespace(dbstore.New(provider), c.Issuer),
		Browser: ax.Browser{
			Login:  login,
			Status: status,
			Policy: policy,
			UI:     InteractionUI,
		},
	})
	if e != nil {
		return e
	}
	mux.Handle("/", op)
	return nil
}
