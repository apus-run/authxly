package endpoints

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	ax "github.com/apus-run/authxly"
)

func TestRouterRejectsAmbiguousRegistrations(t *testing.T) {
	for _, p := range []string{"", "/", "token", "/x/../token", "/t/", "/x?y", "/x#y", "/a%2fb", "/{x}", "/t\n", "/a b", "POST /token", "GET POST /x"} {
		var r Router
		r.Handle(ax.EndpointToken, "GET /token", http.NotFoundHandler())
		r.Handle(ax.EndpointInteraction, p, http.NotFoundHandler())
		if h, err := r.Handler(nil); h != nil || !errors.Is(err, ax.ErrInvalid) {
			t.Errorf("accepted %q", p)
		}
	}
	var r Router
	r.Handle(ax.EndpointToken, "/token", http.NotFoundHandler())
	for _, bad := range []ax.EndpointMiddleware{nil, func(ax.Endpoint, http.Handler) http.Handler { return http.HandlerFunc(nil) }} {
		if h, err := r.Handler(nil, bad); h != nil || !errors.Is(err, ax.ErrInvalid) {
			t.Fatal("nil middleware", err)
		}
	}
	r.Handle(ax.EndpointToken, "/other", http.NotFoundHandler())
	if h, err := r.Handler(nil); h != nil || !errors.Is(err, ax.ErrInvalid) {
		t.Fatal("duplicate endpoint", err)
	}
}

func TestBlockNativeFallback(t *testing.T) {
	var r Router
	r.Block("/revoke")
	r.Handle(ax.EndpointToken, "POST /custom/token", http.NotFoundHandler())
	h, err := r.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(202) }), func(e ax.Endpoint, next http.Handler) http.Handler {
		if e != ax.EndpointToken {
			t.Fatalf("wrapped disabled endpoint %q", e)
		}
		return next
	})
	if err != nil {
		t.Fatal(err)
	}
	for path, status := range map[string]int{"/revoke": 404, "/native": 202} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", path, nil))
		if w.Code != status {
			t.Errorf("%s %d", path, w.Code)
		}
	}
}
