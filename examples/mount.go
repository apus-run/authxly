// Package consumer demonstrates host assembly. Run migrations separately.
package consumer

import (
	"net/http"

	ax "github.com/apus-run/authxly"
	opimpl "github.com/apus-run/authxly/contrib/fosite"
	dbstore "github.com/apus-run/authxly/storage/db"
)

var _ ax.Store = (*dbstore.Store)(nil)

func Mount(mux *http.ServeMux, a *ax.Authority, c opimpl.Config) error {
	h, err := opimpl.New(a, c)
	if err != nil {
		return err
	}
	mux.Handle("/", h)
	return nil
}
