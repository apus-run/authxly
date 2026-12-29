package consumer

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	ax "github.com/apus-run/authxly"
)

func TestHostUISecurityHeadersAndEscaping(t *testing.T) {
	checkHeaders := func(t *testing.T, w *httptest.ResponseRecorder) {
		t.Helper()
		for k, want := range map[string]string{
			"Cache-Control":           "no-store",
			"Referrer-Policy":         "no-referrer",
			"X-Frame-Options":         "DENY",
			"Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; form-action 'self'",
		} {
			if got := w.Header().Get(k); got != want {
				t.Fatalf("header %s=%q want %q", k, got, want)
			}
		}
	}

	// Consent UI escapes untrusted display text and includes approve + deny controls.
	w := httptest.NewRecorder()
	RenderConsent(w, httptest.NewRequest(http.MethodGet, "/authorize", nil), ax.Consent{
		ID:       "id-1",
		CSRF:     "csrf-1",
		ClientID: "web<script>",
		Subject:  "alice",
		Scopes:   []string{"openid", "profile"},
	})
	checkHeaders(t, w)
	body := w.Body.String()
	if strings.Contains(body, "<script>") || !strings.Contains(body, `name="decision" value="deny"`) {
		t.Fatalf("unsafe or incomplete consent page: %s", body)
	}

	// Login UI passes only opaque interaction_id.
	w = httptest.NewRecorder()
	RenderLogin("/login")(w, httptest.NewRequest(http.MethodGet, "/authorize", nil), ax.LoginRequest{
		InteractionID: "handle-99",
		ClientID:      "web",
		Force:         true,
	})
	checkHeaders(t, w)
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), `value="handle-99"`) {
		t.Fatalf("unexpected login page: code=%d body=%s", w.Code, w.Body.String())
	}

	// Logout UI includes confirm and cancel buttons.
	w = httptest.NewRecorder()
	RenderLogout(w, httptest.NewRequest(http.MethodGet, "/logout", nil), ax.LogoutConfirmation{
		ID:       "lc-1",
		CSRF:     "csrf-2",
		ClientID: "web",
		Subject:  "alice",
	})
	checkHeaders(t, w)
	body = w.Body.String()
	if !strings.Contains(body, `value="confirm"`) || !strings.Contains(body, `value="cancel"`) {
		t.Fatalf("incomplete logout page: %s", body)
	}
}
