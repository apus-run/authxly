package providercheck_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	f "github.com/apus-run/authxly/contrib/fosite"
	"github.com/apus-run/authxly/storage/memory"
)

func resourceJAR(t *testing.T, key *ecdsa.PrivateKey, v url.Values, target any) url.Values {
	t.Helper()
	claims := map[string]any{"iss": v.Get("client_id"), "aud": resourceIssuer, "exp": time.Now().Add(time.Minute).Unix()}
	for k := range v {
		claims[k] = v.Get(k)
	}
	claims["resource"] = target
	raw := signES256JWT(t, key, map[string]any{"alg": ax.AlgES256, "kid": "jar"}, claims)
	return url.Values{"client_id": v["client_id"], "request": {raw}}
}

func invalidTarget(t *testing.T, out map[string]any) {
	t.Helper()
	if out["error"] != "invalid_target" || out["access_token"] != nil || out["request_uri"] != nil || out["device_code"] != nil {
		t.Fatalf("expected invalid_target, got %v", out)
	}
}

func TestResourceIndicators(t *testing.T) {
	cfg := resourceConfig(t, memory.New())
	cfg.Resources = []string{secondAPI}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	h := mountResources(t, cfg, &ax.JARConfig{ClientKeys: func(context.Context, string) ([]ax.PublicKey, error) {
		return []ax.PublicKey{{ID: "jar", Algorithm: ax.AlgES256, Public: &key.PublicKey}}, nil
	}})
	sc := f.ServiceConfig{Issuer: resourceIssuer, Audience: primaryAPI, Resources: cfg.Resources, Clients: cfg.Clients, Store: cfg.Store, Allow: cfg.Tokens.AllowService, ResourceAuth: cfg.Tokens.ResourceAuth}
	machine, err := f.NewService(sc)
	check(t, err)
	cfg.Resources[0] = "urn:changed"
	h.authority.Config().Resources[0] = "urn:changed"
	if h.authority.Config().Resources[0] != secondAPI {
		t.Fatal("mutable resource configuration")
	}

	// Exercise both targets on the same registration, plus a client
	// which has no permission to use the default audience.
	for _, pair := range []struct{ client, target string }{{"app", primaryAPI}, {"app", secondAPI}, {"billing", secondAPI}} {
		client, target := pair.client, pair.target
		other := primaryAPI
		if target == primaryAPI {
			other = secondAPI
		}
		for _, kind := range []string{"direct", "par", "jar", "signed-par", "device", "machine", "standalone"} {
			t.Run(client+"/"+target+"/"+kind, func(t *testing.T) {
				t.Parallel()
				switch kind {
				case "machine", "standalone":
					srv := h
					if kind == "standalone" {
						srv.Handler = machine
					}
					v := url.Values{"grant_type": {"client_credentials"}, "scope": {"read"}, "resource": {target}}
					token := srv.post(t, "/token", client, target, v, 200)
					srv.introspect(t, token["access_token"].(string), target, true)
				case "device":
					out := h.post(t, "/device/authorize", client, target, url.Values{"scope": {"read"}, "resource": {target}}, 200)
					code := out["user_code"].(string)
					d, ok, err := h.devices.Lookup(t.Context(), code)
					if err != nil || !ok || d.Audience != target {
						t.Fatal("device offer", err)
					}
					check(t, h.devices.Approve(context.WithValue(t.Context(), expectedTarget{}, target), f.DeviceDecision{Identity: h.identity, RequestID: d.RequestID, UserCode: code, Scopes: d.Scopes}))
					v := url.Values{"grant_type": {ax.GrantTypeDeviceCode}, "device_code": {out["device_code"].(string)}, "resource": {other}}
					invalidTarget(t, h.post(t, "/token", client, target, v, 400))
					v.Del("resource")
					token := h.post(t, "/token", client, target, v, 200)
					h.introspect(t, token["access_token"].(string), target, true)
				default:
					q, verifier := resourceQuery(target)
					q.Set("client_id", client)
					if kind == "jar" || kind == "signed-par" {
						q = resourceJAR(t, key, q, target)
					}
					if kind == "par" || kind == "signed-par" {
						pushed := h.post(t, "/par", client, target, q, 201)
						q = url.Values{"request_uri": {pushed["request_uri"].(string)}, "client_id": {client}}
					}
					u, cookie := h.start(t, q, target, false)
					p := h.prompt(t, u, cookie)
					if p.Audience != target || p.Kind != ax.PromptConsent {
						t.Fatalf("wrong prompt %+v", p)
					}
					code := h.approve(t, p, cookie, target, false)
					v := redeemResource(code, verifier)
					v.Set("resource", other)
					invalidTarget(t, h.post(t, "/token", client, target, v, 400))
					v.Del("resource")
					token := h.post(t, "/token", client, target, v, 200)
					access := token["access_token"].(string)
					h.introspect(t, access, target, true)
					payload, err := base64.RawURLEncoding.DecodeString(strings.Split(token["id_token"].(string), ".")[1])
					check(t, err)
					var claims map[string]any
					check(t, json.Unmarshal(payload, &claims))
					aud, _ := json.Marshal(claims["aud"])
					if claims["selected_resource"] != target || string(aud) != "[\""+client+"\"]" && string(aud) != "\""+client+"\"" {
						t.Fatal("ID token binding", claims)
					}
					r := httptest.NewRequest("GET", resourceIssuer+"/userinfo", nil)
					r.Header.Set("Authorization", "Bearer "+access)
					if target == secondAPI {
						h.request(t, r, 401)
					} else if resourceJSON(t, h.request(t, r, 200))["selected_resource"] != target {
						t.Fatal("userinfo binding")
					}
					refresh := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token["refresh_token"].(string)}, "resource": {other}}
					invalidTarget(t, h.post(t, "/token", client, target, refresh, 400))
					refresh.Del("resource")
					rotated := h.post(t, "/token", client, target, refresh, 200)
					h.introspect(t, rotated["access_token"].(string), target, true)
				}
			})
		}
	}
	t.Run("invalid", func(t *testing.T) {
		for _, targets := range [][]string{{""}, {"relative"}, {"https://api.example/orders#"}, {"urn:bad#x"}, {"https://api.example/orders/"}, {secondAPI, secondAPI}, {"not a uri"}, {"urn:bad%xy"}, {"https://api.example/a[b]"}, {"urn:foo[bar]"}} {
			q, _ := resourceQuery(primaryAPI)
			q["resource"] = targets
			r := httptest.NewRequest("GET", resourceIssuer+"/authorize?"+q.Encode(), nil)
			resp := h.request(t, r, 400)
			if resp.Header.Get("Location") != "" {
				t.Fatal("unsafe redirect")
			}
			invalidTarget(t, resourceJSON(t, resp))
			invalidTarget(t, h.post(t, "/par", "app", "", q, 400))
			invalidTarget(t, h.post(t, "/device/authorize", "app", "", url.Values{"resource": targets, "scope": {"read"}}, 400))
			machineForm := url.Values{"grant_type": {"client_credentials"}, "scope": {"read"}, "resource": targets}
			invalidTarget(t, h.post(t, "/token", "app", "", machineForm, 400))
			if h.post(t, "/token", "unknown", "", machineForm, 401)["error"] != "invalid_client" {
				t.Fatal("authentication priority")
			}
		}
		q, _ := resourceQuery(secondAPI)
		for _, target := range []any{[]string{secondAPI}, nil, 42, "bad", "urn:foo[bar]"} {
			signed := resourceJAR(t, key, q, target)
			invalidTarget(t, h.post(t, "/par", "app", "", signed, 400))
			invalidTarget(t, resourceJSON(t, h.request(t, httptest.NewRequest("GET", resourceIssuer+"/authorize?"+signed.Encode(), nil), 400)))
		}
		signed := resourceJAR(t, key, q, secondAPI)
		signed.Set("resource", primaryAPI)
		if h.post(t, "/par", "app", "", signed, 400)["error"] != "invalid_request" {
			t.Fatal("outer parameter")
		}
		h.request(t, httptest.NewRequest("GET", resourceIssuer+"/authorize?"+signed.Encode(), nil), 400)
		ref := h.post(t, "/par", "app", "", q, 201)["request_uri"].(string)
		outer := url.Values{"request_uri": {ref}, "client_id": {"app"}, "resource": {primaryAPI}}
		h.request(t, httptest.NewRequest("GET", resourceIssuer+"/authorize?"+outer.Encode(), nil), 400)
		outer.Del("resource")
		h.start(t, outer, secondAPI, false)
		for _, bad := range []string{"", "bad", "https://", "https://api.example/#", "urn:test with space", "urn:%XX", "https://api.example/a[b]", "urn:foo[bar]", "https://[name]/"} {
			cfg.Resources = []string{bad}
			sc.Resources = cfg.Resources
			if _, err := ax.New(cfg); !errors.Is(err, ax.ErrInvalid) {
				t.Fatal("accepted config", bad)
			}
			if _, err := f.NewService(sc); !errors.Is(err, ax.ErrInvalid) {
				t.Fatal("accepted service", bad)
			}
		}
	})
}

func TestResourceContinuation(t *testing.T) {
	cfg := resourceConfig(t, memory.New())
	cfg.Resources = []string{secondAPI}
	a, err := ax.New(cfg)
	check(t, err)
	cfg.Consents = a.Admin().Consents()
	h := mountResources(t, cfg, nil)
	svc := h.authority.Interactions()
	q, verifier := resourceQuery(secondAPI)
	u, cookie := h.start(t, q, secondAPI, true)
	login := h.prompt(t, u, cookie)
	if login.Kind != ax.PromptLogin || login.Audience != secondAPI {
		t.Fatal("login", login)
	}
	done, err := svc.Login(t.Context(), login.ID, h.identity)
	check(t, err)
	resume := func(done ax.Completion) *url.URL {
		t.Helper()
		r := httptest.NewRequest("GET", done.ResumeURL, nil)
		wrong := *cookie
		wrong.Value = rand.Text()
		r.AddCookie(&wrong)
		h.request(t, r, 403)
		r = httptest.NewRequestWithContext(context.WithValue(t.Context(), expectedTarget{}, secondAPI), "GET", done.ResumeURL, nil)
		r.AddCookie(cookie)
		loc, err := h.request(t, r, 303).Location()
		check(t, err)
		return loc
	}
	u = resume(done)
	consent := h.prompt(t, u, cookie)
	p, err := svc.Get(t.Context(), consent.ID)
	check(t, err)
	if p.Audience != secondAPI || consent.Audience != secondAPI || p.Kind != ax.PromptConsent {
		t.Fatal("consent", p)
	}
	// Keep the cookie and interaction ID but supply the proof for the wrong audience.
	digest := func(s string) string { sum := sha256.Sum256([]byte(s)); return hex.EncodeToString(sum[:]) }
	binding := func(target string) string {
		proof := digest(resourceIssuer + "\x00" + target + "\x00" + digest(cookie.Value))
		return digest("csrf:" + string(p.ID) + ":" + proof)
	}
	if binding(secondAPI) != consent.CSRF {
		t.Fatal("form proof does not bind the selected resource")
	}
	form := url.Values{"id": {string(p.ID)}, "csrf": {binding(primaryAPI)}, "scope": p.Scopes, "decision": {"approve"}}
	r := httptest.NewRequest("POST", resourceIssuer+"/choose", strings.NewReader(form.Encode()))
	r.AddCookie(cookie)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", resourceIssuer)
	h.request(t, r, 403)
	done, err = svc.Approve(context.WithValue(t.Context(), expectedTarget{}, secondAPI), p.ID, h.identity, ax.GrantDecision{Scopes: p.Scopes, Remember: true})
	check(t, err)
	dest := resume(done)
	v := redeemResource(dest.Query().Get("code"), verifier)
	v["resource"] = []string{primaryAPI, secondAPI}
	invalidTarget(t, h.post(t, "/token", "app", "", v, 400))
	v.Set("resource", primaryAPI)
	if h.post(t, "/token", "unknown", "", v, 401)["error"] != "invalid_client" {
		t.Fatal("client error")
	}
	v.Set("resource", secondAPI)
	out := h.post(t, "/token", "app", secondAPI, v, 200)
	h.introspect(t, out["access_token"].(string), secondAPI, true)
	for _, target := range []string{primaryAPI, secondAPI} {
		q, _ := resourceQuery(target)
		q.Set("prompt", "none")
		r := httptest.NewRequest("GET", resourceIssuer+"/authorize?"+q.Encode(), nil)
		r.AddCookie(cookie)
		loc, err := h.request(t, r, 303).Location()
		check(t, err)
		if target == primaryAPI && loc.Query().Get("error") != "consent_required" || target == secondAPI && loc.Query().Get("code") == "" {
			t.Fatalf("consent isolation %s: %s", target, loc)
		}
	}
	// The same client can access both audiences. An explicit switch still fails.
	refresh := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {out["refresh_token"].(string)}, "resource": {primaryAPI}}
	invalidTarget(t, h.post(t, "/token", "app", "", refresh, 400))
	refresh.Set("resource", secondAPI)
	h.post(t, "/token", "app", secondAPI, refresh, 200)
}

func TestResourceReconfiguration(t *testing.T) {
	cfg := resourceConfig(t, memory.New())
	cfg.Resources = []string{secondAPI}
	h := mountResources(t, cfg, nil)
	cfg.Resources = nil
	limited := mountResources(t, cfg, nil)
	q, verifier := resourceQuery(secondAPI)
	u, cookie := h.start(t, q, secondAPI, false)
	prompt := h.prompt(t, u, cookie)
	if _, err := limited.authority.Interactions().Get(t.Context(), prompt.ID); !ax.IsDenied(err) {
		t.Fatal("disabled resource still visible", err)
	}
	code := h.approve(t, prompt, cookie, secondAPI, false)
	form := redeemResource(code, verifier)
	invalidTarget(t, limited.post(t, "/token", "app", "", form, 400))
	token := h.post(t, "/token", "app", secondAPI, form, 200)
	refresh := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token["refresh_token"].(string)}}
	invalidTarget(t, limited.post(t, "/token", "app", "", refresh, 400))
	h.post(t, "/token", "app", secondAPI, refresh, 200)

	offer := h.post(t, "/device/authorize", "app", "", url.Values{"scope": {"read"}, "resource": {secondAPI}}, 200)
	user := offer["user_code"].(string)
	if _, ok, err := limited.devices.Lookup(t.Context(), user); ok || !ax.IsDenied(err) {
		t.Fatal("device target still enabled")
	}
	poll := url.Values{"grant_type": {ax.GrantTypeDeviceCode}, "device_code": {offer["device_code"].(string)}}
	invalidTarget(t, limited.post(t, "/token", "app", "", poll, 400))
	poll.Set("resource", primaryAPI)
	invalidTarget(t, h.post(t, "/token", "app", "", poll, 400))
	poll.Set("resource", secondAPI)
	if h.post(t, "/token", "app", "", poll, 400)["error"] != "authorization_pending" {
		t.Fatal("wrong poll consumed the pending request")
	}
	v := url.Values{"grant_type": {"client_credentials"}, "scope": {"read"}, "resource": {primaryAPI}}
	invalidTarget(t, h.post(t, "/token", "billing", "", v, 400))
	v.Set("resource", secondAPI)
	invalidTarget(t, limited.post(t, "/token", "app", "", v, 400))
	if h.post(t, "/token", "app", primaryAPI, v, 400)["error"] != "access_denied" {
		t.Fatal("service policy bypassed")
	}
}
