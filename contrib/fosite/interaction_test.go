package fosite

import (
	"encoding/json"
	ax "github.com/apus-run/authxly"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func approve(t *testing.T, cl *http.Client, c Config, p ax.Prompt) *http.Response {
	t.Helper()
	post := func(csrf string) *http.Response {
		r, e := http.NewRequest("POST", c.Issuer+"/confirm", strings.NewReader(url.Values{"id": {p.ID}, "scope": p.Scopes, "csrf": {csrf}}.Encode()))
		must(e)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", c.Issuer)
		res, e := cl.Do(r)
		must(e)
		return res
	}
	deny := post(random())
	deny.Body.Close()
	if deny.StatusCode != 403 {
		t.Fatal("csrf")
	}
	ch := make(chan *http.Response, 2)
	for range 2 {
		go func() { ch <- post(p.CSRF) }()
	}
	ok, loser := <-ch, <-ch
	if ok.StatusCode != 303 {
		ok, loser = loser, ok
	}
	loser.Body.Close()
	if loser.StatusCode != 403 || ok.StatusCode != 303 {
		t.Fatalf("parallel approval %d %d", ok.StatusCode, loser.StatusCode)
	}
	again := post(p.CSRF)
	again.Body.Close()
	if again.StatusCode != 403 {
		t.Fatal("double consent")
	}
	return ok
}

func flowUI(ui ax.Interactions) (string, http.Handler) {
	return "/confirm", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := ax.Bind(r)
		if err != nil {
			w.WriteHeader(403)
			return
		}
		id := ax.InteractionID(r.Form.Get("id"))
		if r.Method == "GET" {
			p, err := ui.Get(r.Context(), id, b)
			if err != nil {
				w.WriteHeader(403)
				return
			}
			_ = json.NewEncoder(w).Encode(p)
			return
		}
		dest, err := ui.Approve(r.Context(), id, b, ax.GrantDecision{Scopes: r.PostForm["scope"]})
		if err != nil {
			if ax.IsDenied(err) {
				w.WriteHeader(403)
			} else {
				w.WriteHeader(503)
			}
			return
		}
		dest.ServeHTTP(w, r)
	})
}
