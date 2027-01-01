package providercheck_test

// This fixture also compiles unchanged in the v1.1 rollback process.
import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	f "github.com/apus-run/authxly/contrib/fosite"
	"golang.org/x/oauth2"
)

const (
	resourceIssuer   = "https://id.example"
	resourceCallback = "https://rp.example/callback"
	resourceSecret   = "resource-test-only-client-secret-0123456789"
	primaryAPI       = "https://api.example/orders"
	secondAPI        = "urn:example:billing"
)

type resourceHost struct {
	http.Handler
	authority *ax.Authority
	devices   *f.Devices
	identity  ax.Identity
}
type expectedTarget struct{}

func resourceConfig(t *testing.T, s ax.Store) ax.Config {
	t.Helper()
	client := ax.Client{ID: "app", Revision: "1", Enabled: true, Scopes: []string{"read", "openid"}, RedirectURIs: []string{resourceCallback},
		GrantTypes: []ax.GrantType{ax.GrantTypeAuthorizationCode, ax.GrantTypeRefreshToken, ax.GrantTypeClientCredentials, ax.GrantTypeDeviceCode}, Audiences: []string{primaryAPI, secondAPI}}
	only := client
	only.ID = "billing"
	only.Audiences = []string{secondAPI}
	clients, err := ax.NewStaticClients(ax.StaticClient{Client: client, Secret: resourceSecret}, ax.StaticClient{Client: only, Secret: resourceSecret})
	if err != nil {
		t.Fatal(err)
	}
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := ax.NewRSAKeySet(x509.MarshalPKCS1PrivateKey(k))
	if err != nil {
		t.Fatal(err)
	}
	allowed := func(ctx context.Context, target string) bool {
		want, _ := ctx.Value(expectedTarget{}).(string)
		return want == "" || want == target
	}
	return ax.Config{Issuer: resourceIssuer, Audience: primaryAPI, Store: s, Clients: clients, Keys: keys,
		Status: ax.StatusFunc(func(context.Context, ax.SessionRef, ax.SubjectID) (bool, error) { return true, nil }),
		Policy: ax.PolicyFunc(func(ctx context.Context, a ax.Access) (bool, error) { return allowed(ctx, a.Audience), nil }),
		Claims: ax.ClaimsSourceFunc(func(ctx context.Context, r ax.ClaimsRequest) (map[string]any, error) {
			return map[string]any{"selected_resource": r.Audience}, nil
		}),
		Tokens: ax.Tokens{Refresh: &ax.RefreshConfig{},
			AllowService: func(ctx context.Context, id ax.ServiceIdentity) (bool, error) { return allowed(ctx, id.Audience), nil },
			ResourceAuth: func(_ context.Context, id, secret string) (string, error) {
				if secret == resourceSecret {
					switch id {
					case "orders":
						return primaryAPI, nil
					case "billing-api":
						return secondAPI, nil
					}
				}
				return "", ax.ErrDenied
			}}}
}
func mountResources(t *testing.T, c ax.Config, jar *ax.JARConfig) resourceHost {
	t.Helper()
	a, err := ax.New(c)
	if err != nil {
		t.Fatal(err)
	}
	who := ax.Identity{Subject: "alice", SessionRef: "session", AuthTime: time.Now().UTC().Truncate(time.Second)}
	cfg := f.Config{Secret: resourceSecret, Device: &ax.DeviceConfig{VerificationURI: resourceIssuer + "/verify"}, PAR: &ax.PARConfig{}, JAR: jar,
		Browser: ax.Browser{Login: ax.CurrentFunc(func(r *http.Request) (ax.Identity, error) {
			if r.Header.Get("X-Test-Anonymous") != "" {
				return ax.Identity{}, http.ErrNoCookie
			}
			return who, nil
		}), UI: ax.FormUI("/choose", func(w http.ResponseWriter, _ *http.Request, p ax.FormPrompt) { _ = json.NewEncoder(w).Encode(p) })}}
	h, err := f.New(a, cfg)
	if err != nil {
		t.Fatal(err)
	}
	devices, err := f.NewDevices(a, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return resourceHost{h, a, devices, who}
}
func resourceQuery(target string) (url.Values, string) {
	verifier := oauth2.GenerateVerifier()
	q := url.Values{"client_id": {"app"}, "response_type": {"code"}, "redirect_uri": {resourceCallback}, "scope": {"openid read"}, "nonce": {rand.Text()}, "state": {rand.Text()}, "code_challenge_method": {"S256"}, "code_challenge": {oauth2.S256ChallengeFromVerifier(verifier)}}
	if target != "" {
		q.Set("resource", target)
	}
	return q, verifier
}

func (h resourceHost) request(t *testing.T, r *http.Request, want int) *http.Response {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != want {
		t.Fatalf("%s %s: got %d, want %d (%s)", r.Method, r.URL.Path, w.Code, want, w.Body.String())
	}
	return w.Result()
}

func resourceJSON(t *testing.T, r *http.Response) map[string]any {
	t.Helper()
	defer r.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(r.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func (h resourceHost) post(t *testing.T, path, client, target string, v url.Values, status int) map[string]any {
	t.Helper()
	ctx := context.WithValue(t.Context(), expectedTarget{}, target)
	r := httptest.NewRequestWithContext(ctx, "POST", resourceIssuer+path, strings.NewReader(v.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetBasicAuth(client, resourceSecret)
	resp := h.request(t, r, status)
	if path == "/revoke" {
		resp.Body.Close()
		return nil
	}
	return resourceJSON(t, resp)
}

func (h resourceHost) introspect(t *testing.T, token, target string, active bool) {
	t.Helper()
	if token == "" {
		t.Fatal("missing token")
	}
	for id, aud := range map[string]string{"orders": primaryAPI, "billing-api": secondAPI} {
		out := h.post(t, "/introspect", id, "", url.Values{"token": {token}}, 200)
		if out["active"] != (active && aud == target) || out["active"] == true && out["aud"] != target {
			t.Fatalf("introspection for %s: %v", id, out)
		}
	}
}

func (h resourceHost) start(t *testing.T, q url.Values, target string, anonymous bool) (*url.URL, *http.Cookie) {
	t.Helper()
	r := httptest.NewRequestWithContext(context.WithValue(t.Context(), expectedTarget{}, target), "GET", resourceIssuer+"/authorize?"+q.Encode(), nil)
	if anonymous {
		r.Header.Set("X-Test-Anonymous", "1")
	}
	resp := h.request(t, r, 303)
	u, err := resp.Location()
	if err != nil || u.Path != "/choose" || len(resp.Cookies()) != 1 {
		t.Fatalf("expected interaction, got %v %v", u, err)
	}
	return u, resp.Cookies()[0]
}
func (h resourceHost) prompt(t *testing.T, u *url.URL, cookie *http.Cookie) ax.FormPrompt {
	t.Helper()
	r := httptest.NewRequest("GET", u.String(), nil)
	r.AddCookie(cookie)
	resp := h.request(t, r, 200)
	defer resp.Body.Close()
	var p ax.FormPrompt
	if err := json.NewDecoder(resp.Body).Decode(&p); err != nil {
		t.Fatal(err)
	}
	return p
}
func (h resourceHost) approve(t *testing.T, p ax.FormPrompt, cookie *http.Cookie, target string, remember bool) string {
	t.Helper()
	v := url.Values{"id": {string(p.ID)}, "csrf": {p.CSRF}, "decision": {"approve"}, "scope": p.Scopes}
	if remember {
		v.Set("remember", "yes")
	}
	r := httptest.NewRequestWithContext(context.WithValue(t.Context(), expectedTarget{}, target), "POST", resourceIssuer+"/choose", strings.NewReader(v.Encode()))
	r.Header.Set("Origin", resourceIssuer)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(cookie)
	u, err := h.request(t, r, 303).Location()
	if err != nil || u.Query().Get("code") == "" {
		t.Fatal("missing code", err)
	}
	return u.Query().Get("code")
}
func redeemResource(code, verifier string) url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {resourceCallback}}
}
