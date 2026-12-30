package consumer

import (
	ax "github.com/apus-run/authxly"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTokenMeter(t *testing.T) {
	m := new(TokenMeter)
	for _, e := range []ax.Endpoint{ax.EndpointToken, ax.EndpointUserInfo} {
		w := httptest.NewRecorder()
		m.Measure(e, http.NotFoundHandler()).ServeHTTP(w, httptest.NewRequest("POST", "/custom", nil))
		if w.Code != 404 {
			t.Fatal(w.Code)
		}
	}
	if m.Count() != 1 {
		t.Fatal(m.Count())
	}
}
