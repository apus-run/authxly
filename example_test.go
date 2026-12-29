package authxly_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"

	ax "github.com/apus-run/authxly"
)

type meter struct {
	ax.Provider
	count *atomic.Int64
}

func (m meter) Token(w http.ResponseWriter, r *http.Request) {
	m.count.Add(1)
	m.Provider.Token(w, r)
}

// This isolated example demonstrates dispatch only. The stub issues no tokens.
func ExampleRoutes_Decorate() {
	routes := ax.Routes{Authorize: "/authorize", Token: "/token", UserInfo: "/userinfo"}
	stub := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	var calls atomic.Int64
	h, err := routes.Decorate(stub, func(next ax.Provider) ax.Provider { return meter{next, &calls} })
	if err != nil {
		panic(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", "/token", nil))
	fmt.Println(w.Code, calls.Load())
	// Output: 204 1
}
