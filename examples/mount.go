// Package consumer demonstrates host assembly. Run migrations separately.
package consumer

import (
	"html/template"
	"net/http"

	ax "github.com/apus-run/authxly"
	opimpl "github.com/apus-run/authxly/contrib/fosite"
	dbstore "github.com/apus-run/authxly/storage/db"
	galadb "github.com/apus-run/gala/components/db"
)

var _ ax.Store = (*dbstore.Store)(nil)

func Mount(mux *http.ServeMux, provider galadb.Provider, c opimpl.Config, login ax.Current, status ax.SessionStatus, policy ax.Policy) error {
	page := template.Must(template.New("consent").Parse(`<p>{{.Subject}} · {{.ClientID}}</p>{{range .Scopes}}<p>{{.}}</p>{{end}}<form method="post" action="/approve"><input type="hidden" name="id" value="{{.ID}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><button>同意</button><button name="decision" value="deny">拒绝</button></form>`))
	op, e := opimpl.New(c, ax.Dependencies{Store: ax.Namespace(dbstore.New(provider), c.Issuer), Login: login, Status: status, Policy: policy, Consent: func(w http.ResponseWriter, r *http.Request, v ax.Consent) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; form-action 'self'")
		_ = page.Execute(w, v)
	}})
	if e != nil {
		return e
	}
	mux.Handle("/", op)
	return nil
}
