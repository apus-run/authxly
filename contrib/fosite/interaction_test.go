package fosite

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func approve(t *testing.T, cl *http.Client, c Config, s []string) *http.Response {
	t.Helper()
	post := func(csrf string) *http.Response {
		r, e := http.NewRequest("POST", c.Issuer+"/approve", strings.NewReader(url.Values{"id": {s[0]}, "csrf": {csrf}}.Encode()))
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
		go func() { ch <- post(s[1]) }()
	}
	ok, loser := <-ch, <-ch
	if ok.StatusCode != 303 {
		ok, loser = loser, ok
	}
	loser.Body.Close()
	if loser.StatusCode != 403 || ok.StatusCode != 303 {
		t.Fatalf("parallel approval %d %d", ok.StatusCode, loser.StatusCode)
	}
	again := post(s[1])
	again.Body.Close()
	if again.StatusCode != 403 {
		t.Fatal("double consent")
	}
	return ok
}
