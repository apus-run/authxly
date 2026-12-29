package consumer

import (
	"net/http"
	"net/http/httptest"
	"testing"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/memory"
)

func TestMultiIssuerRouterIsolation(t *testing.T) {
	issuerA := "https://" + "tenant-a.example.org"
	issuerB := "https://" + "tenant-b.example.org"
	shared := memory.New()
	storeA := TenantStore(shared, issuerA, "a")
	storeB := TenantStore(shared, issuerB, "b")

	if err := storeA.Set(t.Context(), "k", []byte("val-a")); err != nil {
		t.Fatal(err)
	}
	if err := storeB.Set(t.Context(), "k", []byte("val-b")); err != nil {
		t.Fatal(err)
	}
	gotA, err := storeA.Get(t.Context(), "k")
	if err != nil || string(gotA) != "val-a" {
		t.Fatalf("storeA = %q, %v; want val-a", gotA, err)
	}
	gotB, err := storeB.Get(t.Context(), "k")
	if err != nil || string(gotB) != "val-b" {
		t.Fatalf("storeB = %q, %v; want val-b", gotB, err)
	}

	router, err := NewIssuerRouter(map[string]http.Handler{
		issuerA: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("issuer-a"))
		}),
		issuerB: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("issuer-b"))
		}),
	})
	if err != nil {
		t.Fatal(err)
	}

	for host, want := range map[string]string{
		"tenant-a.example.org": "issuer-a",
		"tenant-b.example.org": "issuer-b",
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://"+host+"/.well-known/openid-configuration", nil)
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.String() != want {
			t.Errorf("host %s: got %d %q, want 200 %q", host, rec.Code, rec.Body.String(), want)
		}
	}

	recUnknown := httptest.NewRecorder()
	router.ServeHTTP(recUnknown, httptest.NewRequest(http.MethodGet, "https://"+"unknown.example.org"+"/authorize", nil))
	if recUnknown.Code != http.StatusNotFound {
		t.Errorf("unknown host status = %d, want 404", recUnknown.Code)
	}

	if _, err := NewIssuerRouter(map[string]http.Handler{
		"http://" + "insecure.example.org": http.NotFoundHandler(),
	}); err == nil {
		t.Errorf("expected error for non-HTTPS issuer")
	}

	var _ ax.Store = storeA
}
