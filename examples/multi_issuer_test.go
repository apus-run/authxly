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

	put := func(s ax.Store, value string) {
		t.Helper()
		if err := s.Update(t.Context(), func(tx ax.Tx) error { return tx.StateTx().Set(t.Context(), "k", []byte(value)) }); err != nil {
			t.Fatal(err)
		}
	}
	put(storeA, "val-a")
	put(storeB, "val-b")
	gotA, err := ax.Get(t.Context(), storeA, "k")
	if err != nil || string(gotA) != "val-a" {
		t.Fatalf("storeA = %q, %v; want val-a", gotA, err)
	}
	gotB, err := ax.Get(t.Context(), storeB, "k")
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

func TestPathIssuerRouting(t *testing.T) {
	mark := func(v string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Header().Set("Tenant", v) })
	}
	h, err := NewIssuerRouter(map[string]http.Handler{"https://op.example/t/a": mark("a"), "https://op.example/t/b": mark("b")})
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{"/t/a/token": "a", "/t/b/.well-known/openid-configuration": "b", "/.well-known/oauth-authorization-server/t/a": "a", "/t/ab/token": "", "/t/a/../b/token": "", "/t%2Fa/token": "", "/token": ""} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "https://op.example"+path, nil))
		if got := w.Header().Get("Tenant"); got != want || want == "" && w.Code != 404 {
			t.Fatal(path, got, w.Code)
		}
	}
}

func TestDefaultIssuerPort(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	handlers := map[string]http.Handler{"https://OP.example:443/t": h}
	router, err := NewIssuerRouter(handlers)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"op.example", "OP.example:443"} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest("GET", "https://"+host+"/t/token", nil))
		if w.Code != 204 {
			t.Fatal(host, w.Code)
		}
	}
	handlers["https://op.example/t"] = h
	if _, err = NewIssuerRouter(handlers); err == nil {
		t.Fatal("accepted alias")
	}
}
