// Package browser keeps binding and redirect construction private to Authxly.
package browser

import "net/http"

type Binding struct {
	request  *http.Request
	id, csrf string
}

func Bind(r *http.Request, id, csrf string) Binding { return Binding{r, id, csrf} }
func Request(b Binding, id string) (*http.Request, string) {
	if id == "" || id != b.id {
		return nil, ""
	}
	return b.request, b.csrf
}

type Redirect struct{ location string }

func To(dest string) Redirect { return Redirect{dest} }
func (v Redirect) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if v.location == "" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	http.Redirect(w, r, v.location, http.StatusSeeOther)
}
