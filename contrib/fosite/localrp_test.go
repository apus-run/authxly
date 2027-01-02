package fosite

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"sync"
	"testing"
)

// Test-only RP session after the caller has verified the ID token.
type rpSession struct {
	end  func()
	read func() string
}

func localRP(t *testing.T, sub string) rpSession {
	t.Helper()
	var sessions sync.Map
	sid := random()
	sessions.Store(sid, sub)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, e := r.Cookie("rp")
		if e != nil {
			w.WriteHeader(401)
			return
		}
		if r.Method == "POST" {
			sessions.Delete(c.Value)
			w.WriteHeader(204)
			return
		}
		s, ok := sessions.Load(c.Value)
		if !ok {
			w.WriteHeader(401)
			return
		}
		io.WriteString(w, s.(string))
	}))
	t.Cleanup(srv.Close)
	cl := srv.Client()
	jar, e := cookiejar.New(nil)
	must(e)
	cl.Jar = jar
	req, e := http.NewRequest("GET", srv.URL, nil)
	must(e)
	jar.SetCookies(req.URL, []*http.Cookie{{Name: "rp", Value: sid, HttpOnly: true, Secure: true, Path: "/"}})
	read := func() string {
		r, e := cl.Get(srv.URL)
		must(e)
		defer r.Body.Close()
		b, e := io.ReadAll(r.Body)
		must(e)
		if r.StatusCode != 200 && r.StatusCode != 401 {
			t.Fatal("rp status")
		}
		return string(b)
	}
	if read() != sub {
		t.Fatal("rp session")
	}
	return rpSession{func() {
		r, e := cl.Post(srv.URL, "text/plain", nil)
		must(e)
		r.Body.Close()
		if r.StatusCode != 204 {
			t.Fatal("rp logout")
		}
	}, read}
}
