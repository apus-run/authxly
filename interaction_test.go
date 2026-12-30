package authxly_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	ax "github.com/apus-run/authxly"
)

func TestInteractionBinding(t *testing.T) {
	const issuer = "https://id.example"
	const page = issuer + "/decision"
	for _, tc := range []struct {
		method, target, body string
		origins              []string
	}{
		{"GET", page + "?id=one&id=two", "", nil},
		{"GET", page + "?id=one&csrf=two", "", nil},
		{"PUT", page, "id=one&csrf=two", []string{issuer}},
		{"POST", page + "?id=one", "id=one&csrf=two", []string{issuer}},
		{"POST", page, "id=one&csrf=two", nil},
		{"POST", page, "id=one&csrf=two", []string{issuer, issuer}},
		{"POST", page, "id=one&csrf=two&csrf=three", []string{issuer}},
		{"POST", page, "id=one&id=two&csrf=three", []string{issuer}},
		{"POST", page, "id=one&csrf=two&scope=" + strings.Repeat("s", 16<<10), []string{issuer}},
	} {
		r := httptest.NewRequest(tc.method, tc.target, strings.NewReader(tc.body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header["Origin"] = tc.origins
		if _, err := ax.Bind(r); !ax.IsDenied(err) {
			t.Errorf("accepted %s %s with %d origins, body length %d", tc.method, tc.target, len(tc.origins), len(tc.body))
		}
	}
	w := httptest.NewRecorder()
	ax.Redirect{}.ServeHTTP(w, httptest.NewRequest(http.MethodGet, page, nil))
	if w.Code != http.StatusForbidden || w.Header().Get("Location") != "" {
		t.Fatal("empty redirect delivered")
	}
}
