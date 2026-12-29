// Package providertest provides a reusable, zero-dependency protocol contract
// and security regression suite for any authxly.Provider or OAuth 2.0 / OIDC
// http.Handler implementation.
package providertest

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	ax "github.com/apus-run/authxly"
)

// ClientConfig describes a registered OAuth 2.0 / OIDC client or resource
// server credential used by the contract suite.
type ClientConfig struct {
	ID          string
	Secret      string
	RedirectURI string
	Public      bool
	Scopes      []string
}

// Harness configures a provider under test.
type Harness struct {
	// Issuer is the exact HTTPS origin of the provider (e.g. "https://id.example.org").
	Issuer string
	// Handler is the mounted provider http.Handler. When HTTPClient is nil,
	// requests are dispatched directly against Handler via httptest.ResponseRecorder.
	Handler http.Handler
	// HTTPClient is an optional HTTP client (such as httptest.Server.Client())
	// used when testing over a real TLS listener. When set, requests are sent
	// to Issuer over HTTPClient with redirect following disabled.
	HTTPClient *http.Client
	// Client is the primary client used for authorization and token tests.
	Client ClientConfig
	// ResourceClient holds optional Basic credentials for POST /introspect.
	ResourceClient *ClientConfig
	// Approve optionally completes the host login/consent interaction for an
	// authorization response and returns the final redirect response to the RP.
	Approve func(t *testing.T, client *http.Client, authorizeResp *http.Response) *http.Response
	// Deny optionally completes user denial on the host consent interaction
	// and returns the final redirect response to the RP.
	Deny func(t *testing.T, client *http.Client, authorizeResp *http.Response) *http.Response
}

type discoveryDoc struct {
	Issuer                                     string   `json:"issuer"`
	AuthorizationEndpoint                      string   `json:"authorization_endpoint"`
	TokenEndpoint                              string   `json:"token_endpoint"`
	JWKSURI                                    string   `json:"jwks_uri"`
	UserInfoEndpoint                           string   `json:"userinfo_endpoint"`
	IntrospectionEndpoint                      string   `json:"introspection_endpoint"`
	RevocationEndpoint                         string   `json:"revocation_endpoint"`
	ResponseTypesSupported                     []string `json:"response_types_supported"`
	CodeChallengeMethodsSupported              []string `json:"code_challenge_methods_supported"`
	AuthorizationResponseIssParameterSupported bool     `json:"authorization_response_iss_parameter_supported"`
}

// GeneratePKCE returns a fresh RFC 7636 S256 verifier and challenge pair.
func GeneratePKCE() (verifier, challenge string) {
	var raw [32]byte
	_, _ = rand.Read(raw[:])
	verifier = base64.RawURLEncoding.EncodeToString(raw[:])
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge
}

func randomToken() string {
	var raw [24]byte
	_, _ = rand.Read(raw[:])
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

func (h Harness) client(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	var transport http.RoundTripper
	if h.HTTPClient != nil && h.HTTPClient.Transport != nil {
		transport = h.HTTPClient.Transport
	} else {
		transport = handlerTransport{handler: h.Handler}
	}
	return &http.Client{
		Transport: transport,
		Jar:       jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

type handlerTransport struct {
	handler http.Handler
}

func (rt handlerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.handler.ServeHTTP(rec, req)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

// Run executes the cross-engine OAuth 2.0 / OIDC contract and security suite.
func Run(t *testing.T, h Harness) {
	t.Helper()
	if h.Issuer == "" {
		t.Fatal("providertest: Harness.Issuer is required")
	}
	if h.Handler == nil && h.HTTPClient == nil {
		t.Fatal("providertest: Harness.Handler or Harness.HTTPClient is required")
	}
	if h.Client.ID == "" || h.Client.RedirectURI == "" {
		t.Fatal("providertest: Harness.Client.ID and RedirectURI are required")
	}

	var doc discoveryDoc
	t.Run("DiscoveryAndJWKS", func(t *testing.T) {
		doc = runDiscoveryAndJWKS(t, h)
	})
	t.Run("AuthorizeSecurity", func(t *testing.T) {
		runAuthorizeSecurity(t, h, doc)
	})
	t.Run("TokenSecurity", func(t *testing.T) {
		runTokenSecurity(t, h, doc)
	})
	t.Run("UserInfoSecurity", func(t *testing.T) {
		runUserInfoSecurity(t, h, doc)
	})
	if doc.IntrospectionEndpoint != "" || doc.RevocationEndpoint != "" {
		t.Run("IntrospectionAndRevocation", func(t *testing.T) {
			runIntrospectionAndRevocation(t, h, doc)
		})
	}
	if h.Approve != nil {
		t.Run("CodeFlowAndReplay", func(t *testing.T) {
			runCodeFlowAndReplay(t, h, doc)
		})
	}
	if h.Deny != nil {
		t.Run("DenyFlow", func(t *testing.T) {
			runDenyFlow(t, h, doc)
		})
	}
}

func runDiscoveryAndJWKS(t *testing.T, h Harness) discoveryDoc {
	t.Helper()
	c := h.client(t)
	resp, err := c.Get(h.Issuer + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatalf("GET discovery: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("discovery status = %d, want 200", resp.StatusCode)
	}
	var doc discoveryDoc
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatalf("decode discovery: %v", err)
	}
	if doc.Issuer != h.Issuer {
		t.Errorf("discovery issuer = %q, want %q", doc.Issuer, h.Issuer)
	}
	for name, ep := range map[string]string{
		"authorization_endpoint": doc.AuthorizationEndpoint,
		"token_endpoint":         doc.TokenEndpoint,
		"jwks_uri":               doc.JWKSURI,
		"userinfo_endpoint":      doc.UserInfoEndpoint,
	} {
		if ep == "" {
			t.Errorf("discovery missing %s", name)
		}
	}
	if !slices.Contains(doc.ResponseTypesSupported, "code") {
		t.Errorf("response_types_supported = %v, want code", doc.ResponseTypesSupported)
	}
	if !slices.Contains(doc.CodeChallengeMethodsSupported, "S256") {
		t.Errorf("code_challenge_methods_supported = %v, want S256", doc.CodeChallengeMethodsSupported)
	}
	if !doc.AuthorizationResponseIssParameterSupported {
		t.Errorf("authorization_response_iss_parameter_supported = false, want true (RFC 9207)")
	}

	jwksResp, err := c.Get(doc.JWKSURI)
	if err != nil {
		t.Fatalf("GET jwks: %v", err)
	}
	defer jwksResp.Body.Close()
	if jwksResp.StatusCode != http.StatusOK {
		t.Fatalf("jwks status = %d, want 200", jwksResp.StatusCode)
	}
	var jwks struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.NewDecoder(jwksResp.Body).Decode(&jwks); err != nil {
		t.Fatalf("decode jwks: %v", err)
	}
	if len(jwks.Keys) == 0 {
		t.Fatalf("jwks contains no keys")
	}
	for i, k := range jwks.Keys {
		for _, secretField := range []string{"d", "p", "q", "dp", "dq", "qi", "k"} {
			if _, leaked := k[secretField]; leaked {
				t.Errorf("jwks.keys[%d] leaks private/symmetric field %q", i, secretField)
			}
		}
	}
	return doc
}

func runAuthorizeSecurity(t *testing.T, h Harness, doc discoveryDoc) {
	t.Helper()
	authEP := doc.AuthorizationEndpoint
	if authEP == "" {
		authEP = h.Issuer + "/authorize"
	}
	scopes := "openid"
	if len(h.Client.Scopes) > 0 {
		scopes = strings.Join(h.Client.Scopes, " ")
	}
	_, challenge := GeneratePKCE()

	cases := []struct {
		name       string
		rawQuery   string
		noRedirect bool
		mustNoCode bool
	}{
		{
			name: "unknown_client_no_redirect",
			rawQuery: url.Values{
				"client_id":             {"unknown-client-xyz"},
				"redirect_uri":          {h.Client.RedirectURI},
				"response_type":         {"code"},
				"scope":                 {scopes},
				"state":                 {"st1"},
				"nonce":                 {"nc1"},
				"code_challenge":        {challenge},
				"code_challenge_method": {"S256"},
			}.Encode(),
			noRedirect: true,
		},
		{
			name: "unregistered_redirect_no_redirect",
			rawQuery: url.Values{
				"client_id":             {h.Client.ID},
				"redirect_uri":          {h.Client.RedirectURI + "/evil"},
				"response_type":         {"code"},
				"scope":                 {scopes},
				"state":                 {"st2"},
				"nonce":                 {"nc2"},
				"code_challenge":        {challenge},
				"code_challenge_method": {"S256"},
			}.Encode(),
			noRedirect: true,
		},
		{
			name:       "duplicate_redirect_uri_no_redirect",
			rawQuery:   "client_id=" + url.QueryEscape(h.Client.ID) + "&redirect_uri=" + url.QueryEscape(h.Client.RedirectURI) + "&redirect_uri=" + url.QueryEscape(h.Client.RedirectURI) + "&response_type=code&scope=" + url.QueryEscape(scopes) + "&state=st3&nonce=nc3&code_challenge=" + url.QueryEscape(challenge) + "&code_challenge_method=S256",
			noRedirect: true,
		},
		{
			name: "plain_pkce_rejected",
			rawQuery: url.Values{
				"client_id":             {h.Client.ID},
				"redirect_uri":          {h.Client.RedirectURI},
				"response_type":         {"code"},
				"scope":                 {scopes},
				"state":                 {"st4"},
				"nonce":                 {"nc4"},
				"code_challenge":        {challenge},
				"code_challenge_method": {"plain"},
			}.Encode(),
			mustNoCode: true,
		},
		{
			name: "openid_missing_nonce_rejected",
			rawQuery: url.Values{
				"client_id":             {h.Client.ID},
				"redirect_uri":          {h.Client.RedirectURI},
				"response_type":         {"code"},
				"scope":                 {"openid"},
				"state":                 {"st5"},
				"code_challenge":        {challenge},
				"code_challenge_method": {"S256"},
			}.Encode(),
			mustNoCode: true,
		},
	}

	c := h.client(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := c.Get(authEP + "?" + tc.rawQuery)
			if err != nil {
				t.Fatalf("GET authorize: %v", err)
			}
			defer resp.Body.Close()
			if tc.noRedirect {
				if resp.StatusCode != http.StatusBadRequest {
					t.Errorf("status = %d, want 400", resp.StatusCode)
				}
				if loc := resp.Header.Get("Location"); loc != "" {
					t.Errorf("unexpected Location header %q on untrusted redirect/client", loc)
				}
				return
			}
			if tc.mustNoCode {
				if loc := resp.Header.Get("Location"); loc != "" {
					u, _ := url.Parse(loc)
					if u != nil && u.Query().Get("code") != "" {
						t.Errorf("issued authorization code on invalid request: %s", loc)
					}
				} else if resp.StatusCode < 400 {
					t.Errorf("status = %d, want >= 400 or error redirect", resp.StatusCode)
				}
			}
		})
	}
}

func runTokenSecurity(t *testing.T, h Harness, doc discoveryDoc) {
	t.Helper()
	tokenEP := doc.TokenEndpoint
	if tokenEP == "" {
		tokenEP = h.Issuer + "/token"
	}
	c := h.client(t)

	t.Run("rejects_json_content_type", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodPost, tokenEP, strings.NewReader(`{"grant_type":"authorization_code"}`))
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("status = %d, want 400", resp.StatusCode)
		}
		assertNoStore(t, resp)
	})

	t.Run("rejects_unsupported_grant_type", func(t *testing.T) {
		form := url.Values{"grant_type": {"password"}}.Encode()
		req, _ := http.NewRequest(http.MethodPost, tokenEP, strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("status = %d, want 400", resp.StatusCode)
		}
		assertNoStore(t, resp)
		var body map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil || body["error"] != "unsupported_grant_type" {
			t.Errorf("error = %v, want unsupported_grant_type", body["error"])
		}
	})
}

func runUserInfoSecurity(t *testing.T, h Harness, doc discoveryDoc) {
	t.Helper()
	ep := doc.UserInfoEndpoint
	if ep == "" {
		ep = h.Issuer + "/userinfo"
	}
	c := h.client(t)

	t.Run("missing_bearer_401", func(t *testing.T) {
		resp, err := c.Get(ep)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", resp.StatusCode)
		}
		if !strings.HasPrefix(resp.Header.Get("WWW-Authenticate"), "Bearer") {
			t.Errorf("WWW-Authenticate = %q, want Bearer challenge", resp.Header.Get("WWW-Authenticate"))
		}
		assertNoStore(t, resp)
	})

	t.Run("invalid_bearer_401", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodGet, ep, nil)
		req.Header.Set("Authorization", "Bearer invalid-token-"+randomToken())
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("status = %d, want 401", resp.StatusCode)
		}
		assertNoStore(t, resp)
	})
}

func runIntrospectionAndRevocation(t *testing.T, h Harness, doc discoveryDoc) {
	t.Helper()
	c := h.client(t)

	if doc.IntrospectionEndpoint != "" {
		t.Run("introspect_unauthenticated_401", func(t *testing.T) {
			req, _ := http.NewRequest(http.MethodPost, doc.IntrospectionEndpoint, strings.NewReader("token=unknown"))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Errorf("status = %d, want 401", resp.StatusCode)
			}
			assertNoStore(t, resp)
		})

		t.Run("introspect_get_405", func(t *testing.T) {
			resp, err := c.Get(doc.IntrospectionEndpoint)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusMethodNotAllowed {
				t.Errorf("status = %d, want 405", resp.StatusCode)
			}
		})

		if h.ResourceClient != nil {
			t.Run("introspect_unknown_token_inactive", func(t *testing.T) {
				req, _ := http.NewRequest(http.MethodPost, doc.IntrospectionEndpoint, strings.NewReader("token=unknown-"+randomToken()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.SetBasicAuth(url.QueryEscape(h.ResourceClient.ID), url.QueryEscape(h.ResourceClient.Secret))
				resp, err := c.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status = %d, want 200", resp.StatusCode)
				}
				assertNoStore(t, resp)
				var out struct {
					Active bool `json:"active"`
				}
				if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.Active {
					t.Errorf("unknown token active = %v (err=%v), want false", out.Active, err)
				}
			})
		}
	}

	if doc.RevocationEndpoint != "" {
		t.Run("revoke_unauthenticated_401", func(t *testing.T) {
			req, _ := http.NewRequest(http.MethodPost, doc.RevocationEndpoint, strings.NewReader("token=unknown"))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Errorf("status = %d, want 401", resp.StatusCode)
			}
			assertNoStore(t, resp)
		})
	}
}

func runCodeFlowAndReplay(t *testing.T, h Harness, doc discoveryDoc) {
	t.Helper()
	c := h.client(t)
	verifier, challenge := GeneratePKCE()
	state := "st-" + randomToken()
	nonce := "nc-" + randomToken()
	scopes := "openid"
	if len(h.Client.Scopes) > 0 {
		scopes = strings.Join(h.Client.Scopes, " ")
	}
	q := url.Values{
		"client_id":             {h.Client.ID},
		"redirect_uri":          {h.Client.RedirectURI},
		"response_type":         {"code"},
		"scope":                 {scopes},
		"state":                 {state},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	if slices.Contains(strings.Split(scopes, " "), "openid") {
		q.Set("nonce", nonce)
	}
	authResp, err := c.Get(doc.AuthorizationEndpoint + "?" + q.Encode())
	if err != nil {
		t.Fatalf("GET authorize: %v", err)
	}
	cbResp := h.Approve(t, c, authResp)
	if cbResp == nil {
		t.Fatal("Approve hook returned nil response")
	}
	defer cbResp.Body.Close()
	if cbResp.StatusCode < 300 || cbResp.StatusCode >= 400 {
		t.Fatalf("callback status = %d, want 3xx", cbResp.StatusCode)
	}
	loc, err := url.Parse(cbResp.Header.Get("Location"))
	if err != nil {
		t.Fatalf("parse callback Location: %v", err)
	}
	if !strings.HasPrefix(loc.String(), h.Client.RedirectURI) {
		t.Fatalf("callback Location = %q, want prefix %q", loc.String(), h.Client.RedirectURI)
	}
	if got := loc.Query().Get("state"); got != state {
		t.Errorf("callback state = %q, want %q", got, state)
	}
	if got := loc.Query().Get("iss"); got != h.Issuer {
		t.Errorf("callback iss = %q, want %q (RFC 9207)", got, h.Issuer)
	}
	code := loc.Query().Get("code")
	if code == "" {
		t.Fatalf("callback missing code: %s", loc.String())
	}

	exchange := func(v string) *http.Response {
		form := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {code},
			"redirect_uri":  {h.Client.RedirectURI},
			"code_verifier": {v},
		}
		if h.Client.Public {
			form.Set("client_id", h.Client.ID)
		}
		req, _ := http.NewRequest(http.MethodPost, doc.TokenEndpoint, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if !h.Client.Public {
			req.SetBasicAuth(url.QueryEscape(h.Client.ID), url.QueryEscape(h.Client.Secret))
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("POST token: %v", err)
		}
		return resp
	}

	// Wrong verifier must fail without burning the code.
	badResp := exchange("wrong-verifier-" + randomToken())
	badBody, _ := io.ReadAll(badResp.Body)
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("wrong verifier status = %d (%s), want 400", badResp.StatusCode, string(badBody))
	}
	assertNoStore(t, badResp)

	// Valid verifier succeeds.
	okResp := exchange(verifier)
	defer okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(okResp.Body)
		t.Fatalf("valid exchange status = %d (%s), want 200", okResp.StatusCode, string(body))
	}
	assertNoStore(t, okResp)
	var tok struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		IDToken     string `json:"id_token"`
	}
	if err := json.NewDecoder(okResp.Body).Decode(&tok); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	if tok.AccessToken == "" || !strings.EqualFold(tok.TokenType, "Bearer") {
		t.Fatalf("unexpected token response: %+v", tok)
	}
	if slices.Contains(strings.Split(scopes, " "), "openid") && tok.IDToken == "" {
		t.Errorf("openid flow returned empty id_token")
	}

	// UserInfo succeeds with freshly issued access token.
	uiReq, _ := http.NewRequest(http.MethodGet, doc.UserInfoEndpoint, nil)
	uiReq.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	uiResp, err := c.Do(uiReq)
	if err != nil {
		t.Fatalf("GET userinfo: %v", err)
	}
	uiResp.Body.Close()
	if uiResp.StatusCode != http.StatusOK {
		t.Fatalf("userinfo status = %d, want 200", uiResp.StatusCode)
	}

	// Replaying the authorization code must fail AND revoke the derived access token (A12).
	replayResp := exchange(verifier)
	replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("code replay status = %d, want 400", replayResp.StatusCode)
	}

	uiReq2, _ := http.NewRequest(http.MethodGet, doc.UserInfoEndpoint, nil)
	uiReq2.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	uiResp2, err := c.Do(uiReq2)
	if err != nil {
		t.Fatalf("GET userinfo after replay: %v", err)
	}
	uiResp2.Body.Close()
	if uiResp2.StatusCode != http.StatusUnauthorized {
		t.Errorf("userinfo after code replay status = %d, want 401 (derived grant must be revoked)", uiResp2.StatusCode)
	}
}

func runDenyFlow(t *testing.T, h Harness, doc discoveryDoc) {
	t.Helper()
	c := h.client(t)
	_, challenge := GeneratePKCE()
	state := "deny-" + randomToken()
	nonce := "nc-" + randomToken()
	scopes := "openid"
	if len(h.Client.Scopes) > 0 {
		scopes = strings.Join(h.Client.Scopes, " ")
	}
	q := url.Values{
		"client_id":             {h.Client.ID},
		"redirect_uri":          {h.Client.RedirectURI},
		"response_type":         {"code"},
		"scope":                 {scopes},
		"state":                 {state},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	if slices.Contains(strings.Split(scopes, " "), "openid") {
		q.Set("nonce", nonce)
	}
	authResp, err := c.Get(doc.AuthorizationEndpoint + "?" + q.Encode())
	if err != nil {
		t.Fatalf("GET authorize: %v", err)
	}
	cbResp := h.Deny(t, c, authResp)
	if cbResp == nil {
		t.Fatal("Deny hook returned nil response")
	}
	defer cbResp.Body.Close()
	if cbResp.StatusCode != http.StatusSeeOther {
		t.Errorf("deny redirect status = %d, want 303", cbResp.StatusCode)
	}
	loc, err := url.Parse(cbResp.Header.Get("Location"))
	if err != nil {
		t.Fatalf("parse deny Location: %v", err)
	}
	if !strings.HasPrefix(loc.String(), h.Client.RedirectURI) {
		t.Errorf("deny Location = %q, want prefix %q", loc.String(), h.Client.RedirectURI)
	}
	if loc.Query().Get("error") != "access_denied" {
		t.Errorf("deny error = %q, want access_denied", loc.Query().Get("error"))
	}
	if loc.Query().Get("state") != state {
		t.Errorf("deny state = %q, want %q", loc.Query().Get("state"), state)
	}
	if loc.Query().Get("code") != "" {
		t.Errorf("deny unexpectedly returned code")
	}
}

func assertNoStore(t *testing.T, resp *http.Response) {
	t.Helper()
	if !strings.Contains(strings.ToLower(resp.Header.Get("Cache-Control")), "no-store") {
		t.Errorf("Cache-Control = %q, want no-store", resp.Header.Get("Cache-Control"))
	}
}

type countDecorator struct {
	ax.Provider
	hits *atomic.Int64
}

func (d countDecorator) Token(w http.ResponseWriter, r *http.Request) {
	d.hits.Add(1)
	d.Provider.Token(w, r)
}

// RunProviderContract verifies that a custom authxly.Provider works cleanly
// with Routes.Handler and Decorator composition without bypassing outer layers.
func RunProviderContract(t *testing.T, p ax.Provider, routes ax.Routes) {
	t.Helper()
	var hits atomic.Int64
	h, err := routes.Handler(p, nil, func(next ax.Provider) ax.Provider {
		return countDecorator{Provider: next, hits: &hits}
	})
	if err != nil {
		t.Fatalf("routes.Handler: %v", err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, routes.Token, nil)
	h.ServeHTTP(rec, req)
	if hits.Load() != 1 {
		t.Errorf("Token decorator hits = %d, want 1", hits.Load())
	}

	// Unmatched path with nil fallback must return 404.
	rec404 := httptest.NewRecorder()
	h.ServeHTTP(rec404, httptest.NewRequest(http.MethodGet, "/__providertest_not_found__", nil))
	if rec404.Code != http.StatusNotFound {
		t.Errorf("unmatched path status = %d, want 404", rec404.Code)
	}
}
