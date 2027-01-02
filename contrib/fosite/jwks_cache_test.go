package fosite

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/ory/fosite"
)

// Exercise the actual generic cache used by Fosite without importing
// its implementation into the adapter or relying on asynchronous admission.
func TestJWKSCacheRefresh(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"keys":[{"kty":"oct","kid":"key-%d","k":"AQIDBA"}]}`, calls.Add(1))
	}))
	defer server.Close()
	fetch := fosite.NewDefaultJWKSFetcherStrategy()
	for _, tc := range []struct {
		refresh bool
		want    string
	}{
		{false, "key-1"},
		{false, "key-1"},
		{true, "key-2"},
		{false, "key-2"},
	} {
		set, err := fetch.Resolve(t.Context(), server.URL, tc.refresh)
		if err != nil {
			t.Fatal(err)
		}
		if len(set.Keys) != 1 || set.Keys[0].KeyID != tc.want {
			t.Fatalf("refresh=%t: expected %s", tc.refresh, tc.want)
		}
		fetch.(*fosite.DefaultJWKSFetcherStrategy).WaitForCache()
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("JWKS calls=%d", got)
	}
}
