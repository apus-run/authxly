package providercheck_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	ax "github.com/apus-run/authxly"
	f "github.com/apus-run/authxly/contrib/fosite"
	"github.com/apus-run/authxly/storage/kv"
	"github.com/apus-run/authxly/storage/memory"
)

func signES256JWT(t *testing.T, priv *ecdsa.PrivateKey, header, claims map[string]any) string {
	t.Helper()
	hb, err := json.Marshal(header)
	check(t, err)
	cb, err := json.Marshal(claims)
	check(t, err)
	enc := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
	sum := sha256.Sum256([]byte(enc))
	r, s, err := ecdsa.Sign(rand.Reader, priv, sum[:])
	check(t, err)
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return enc + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func makeES256DPoPProof(t *testing.T, priv *ecdsa.PrivateKey, method, uri, jti string) string {
	t.Helper()
	xb := make([]byte, 32)
	yb := make([]byte, 32)
	priv.X.FillBytes(xb)
	priv.Y.FillBytes(yb)
	header := map[string]any{
		"typ": "dpop+jwt",
		"alg": ax.AlgES256,
		"jwk": map[string]any{
			"kty": "EC",
			"crv": "P-256",
			"x":   base64.RawURLEncoding.EncodeToString(xb),
			"y":   base64.RawURLEncoding.EncodeToString(yb),
		},
	}
	claims := map[string]any{
		"jti": jti,
		"htm": method,
		"htu": uri,
		"iat": time.Now().Unix(),
	}
	return signES256JWT(t, priv, header, claims)
}

// TestP2RFCExtensionsFositeEndToEnd exercises OAuth 2.0 protocol
// extensions wired into contrib/fosite over real HTTPS:
//   - RFC 8628 Device Authorization Grant (/device/authorize + /token polling)
//   - RFC 8693 OAuth 2.0 Token Exchange (/token token-exchange + scope/audience guards)
//   - RFC 9126 Pushed Authorization Requests (/par + single-use request_uri + RequirePAR)
//   - RFC 9449 proof checking only (Bearer issuance, RequireDPoP and replay guard)
//   - RFC 9101 JAR (signed request object on /par + RequireJAR)
func TestP2RFCExtensionsFositeEndToEnd(t *testing.T) {

	sessions := newTestSessionBox("rfc_op")

	srv := httptest.NewUnstartedServer(nil)
	issuer := "https://" + srv.Listener.Addr().String()
	store := &ackStore{Store: kv.Namespace(memory.New(), issuer)}
	scopedStore := store

	opKey, err := rsa.GenerateKey(rand.Reader, 2048)
	check(t, err)
	jarKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	dpopKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)

	fapiSecret := oauth2.GenerateVerifier()
	deviceSecret := oauth2.GenerateVerifier()

	var denyDevice, limited atomic.Bool
	clients := staticClients(t, []ax.StaticClient{
		{
			Secret: fapiSecret,
			Client: ax.Client{
				Revision:     "v1",
				Enabled:      true,
				GrantTypes:   []ax.GrantType{ax.GrantTypeAuthorizationCode, ax.GrantTypeRefreshToken, ax.GrantTypeClientCredentials, ax.GrantTypeTokenExchange},
				Audiences:    []string{"api", "downstream-api"},
				ID:           "fapi",
				RedirectURIs: []string{callback},

				Scopes: []string{"openid", "profile", "read"},
			},
		},
		{
			Secret: deviceSecret,
			Client: ax.Client{
				Revision:     "v1",
				Enabled:      true,
				GrantTypes:   []ax.GrantType{ax.GrantTypeDeviceCode},
				Audiences:    []string{"api"},
				ID:           "tv",
				RedirectURIs: []string{callback},

				Scopes: []string{"read", "write"},
			},
		},
	})
	deps := setup{
		Config: ax.Config{
			Store:  scopedStore,
			Status: sessions,
			Policy: ax.PolicyFunc(func(_ context.Context, a ax.Access) (bool, error) {
				return a.Subject == "alice" && !(a.ClientID == "tv" && denyDevice.Load()), nil
			}),
			Tokens: ax.Tokens{
				Refresh:      &ax.RefreshConfig{},
				AllowService: func(_ context.Context, svc ax.ServiceIdentity) (bool, error) { return svc.ClientID == "fapi", nil },
				ResourceAuth: func(_ context.Context, id, secret string) (string, error) {
					if secret == "rs-secret" && (id == "api" || id == "downstream-api") {
						return id, nil
					}
					return "", ax.ErrDenied
				},
			},
		},
		HTTP: f.Config{
			Device: &ax.DeviceConfig{
				VerificationURI: issuer + "/device",
				AllowLookup: func(context.Context) error {
					if limited.Load() {
						return ax.ErrDenied
					}
					return nil
				},
				TTL:       5 * time.Minute,
				Interval:  5 * time.Second,
				AccessTTL: 5 * time.Minute,
			},
			Exchange: &ax.ExchangeConfig{
				AllowDelegation: true,
				Allow: func(_ context.Context, req ax.TokenExchangeRequest) (ax.TokenExchangeDecision, bool, error) {
					if req.TargetAudience != "downstream-api" {
						return ax.TokenExchangeDecision{}, false, nil
					}
					wantAudience := "api"
					if req.ChainDepth > 1 {
						wantAudience = "downstream-api"
					}
					if req.ChainDepth < 1 || req.ChainDepth > 3 || req.SourceExpiresAt.IsZero() {
						t.Error("missing exchange constraints")
					}
					if !slices.Equal(req.SourceScopes, []string{"read"}) || req.SourceAudience != wantAudience {
						t.Error("exchange did not receive the narrowed access grant")
					}
					return ax.TokenExchangeDecision{
						Audience: req.TargetAudience,
						Scopes:   req.RequestedScopes,
						TTL:      time.Hour,
					}, true, nil
				},
			},
			PAR: &ax.PARConfig{
				TTL:        time.Minute,
				RequirePAR: true,
			},
			DPoP: &ax.DPoPConfig{
				MaxAge:      time.Minute,
				RequireDPoP: true,
			},
			JAR: &ax.JARConfig{
				RequireJAR: true,
				ClientKeys: func(_ context.Context, clientID string) ([]ax.PublicKey, error) {
					if clientID == "fapi" {
						return []ax.PublicKey{{ID: "jar-1", Algorithm: ax.AlgES256, Public: &jarKey.PublicKey}}, nil
					}
					return nil, nil
				},
			},
			Browser: ax.Browser{Login: sessions, UI: testUI(nil)},
		},
	}
	deps.Clients = clients
	deps.Keys = signingKeys(t, x509.MarshalPKCS1PrivateKey(opKey))
	deps.HTTP.Secret = oauth2.GenerateVerifier()
	a := deps.authority(t, issuer)
	op, err := f.New(a, deps.HTTP)
	check(t, err)
	devices, err := f.NewDevices(a, deps.HTTP)
	check(t, err)
	srv.Config.Handler = op
	srv.StartTLS()
	t.Cleanup(srv.Close)

	httpClient := srv.Client()
	browser := &http.Client{
		Jar:           newPerOriginJar(),
		Transport:     httpClient.Transport,
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	originURL, _ := url.Parse(issuer)
	cookieVal, sessionRef := sessions.create("alice")
	browser.Jar.SetCookies(originURL, []*http.Cookie{{Name: "rfc_op", Value: cookieVal, Path: "/", Secure: true}})

	postForm := func(path, clientID, secret, dpopHeader string, form url.Values) (int, []byte) {
		req, err := http.NewRequest(http.MethodPost, issuer+path, strings.NewReader(form.Encode()))
		check(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if clientID != "" {
			req.SetBasicAuth(clientID, secret)
		}
		if dpopHeader != "" {
			req.Header.Set("DPoP", dpopHeader)
		}
		res, err := httpClient.Do(req)
		check(t, err)
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		check(t, err)
		return res.StatusCode, body
	}

	unknownCommit := func(status int, body []byte) {
		t.Helper()
		if store.failAt.Load() != 0 || status != 503 || strings.TrimSpace(string(body)) != `{"error":"temporarily_unavailable"}` {
			t.Errorf("lost acknowledgement: HTTP %d, want 503 without credentials", status)
		}
	}
	// Each grant must authenticate before consuming a proof. The same
	// proof must still work on the first authenticated request.
	authenticatedPost := func(id, secret, proof string, form url.Values) (int, []byte) {
		t.Helper()
		if status, _ := postForm("/token", id, "wrong", proof, form); status != 401 {
			t.Fatalf("%s authentication: %d", form.Get("grant_type"), status)
		}
		return postForm("/token", id, secret, proof, form)
	}
	inspect := func(token, audience, client, scope string) {
		t.Helper()
		status, body := postForm("/introspect", audience, "rs-secret", "", url.Values{"token": {token}})
		var claims map[string]any
		check(t, json.Unmarshal(body, &claims))
		if status != 200 {
			t.Fatalf("introspection status %d", status)
		}
		if client == "" {
			if len(claims) != 1 || claims["active"] != false {
				t.Fatal("inactive token disclosed claims")
			}
			return
		}
		if claims["active"] != true || claims["client_id"] != client || claims["aud"] != audience || claims["sub"] != "alice" || claims["scope"] != scope {
			t.Fatalf("unexpected claims for %s: %v", client, claims)
		}
	}
	revoke := func(token, client, secret string) {
		t.Helper()
		if status, _ := postForm("/revoke", client, secret, "", url.Values{"token": {token}}); status != 200 {
			t.Fatalf("revocation status %d", status)
		}
	}
	secrets := map[string]string{"tv": deviceSecret, "fapi": fapiSecret}
	revoked := map[string]string{}
	verifyLifecycle := func(token, audience, owner, other, wrongAudience string) {
		t.Helper()
		inspect(token, audience, owner, "read")
		inspect(token, wrongAudience, "", "")
		revoke(token, other, secrets[other])
		inspect(token, audience, owner, "read")
		revoke(token, owner, secrets[owner])
		inspect(token, audience, "", "")
		revoked[token] = audience
	}

	// Enabling a handler never grants it to other authenticated clients.
	for _, tc := range []struct{ client, path, kind string }{
		{"tv", "/token", ax.GrantTypeClientCredentials},
		{"tv", "/token", ax.GrantTypeRefreshToken},
		{"tv", "/token", ax.GrantTypeTokenExchange},
		{"fapi", "/token", ax.GrantTypeDeviceCode},
		{"fapi", "/device/authorize", ""},
	} {
		form := url.Values{}
		if tc.kind != "" {
			form.Set("grant_type", tc.kind)
		}
		proof := makeES256DPoPProof(t, dpopKey, http.MethodPost, issuer+"/token", rand.Text())
		status, body := postForm(tc.path, tc.client, secrets[tc.client], proof, form)
		if status != 400 || !strings.Contains(string(body), `"unauthorized_client"`) {
			t.Fatalf("%s %s: %d", tc.client, tc.kind, status)
		}
	}

	// --- 1. Discovery advertises only implemented capabilities ---
	{
		res, err := httpClient.Get(issuer + "/.well-known/openid-configuration")
		check(t, err)
		var meta struct {
			GrantTypes               []string        `json:"grant_types_supported"`
			DeviceEndpoint           string          `json:"device_authorization_endpoint"`
			PAREndpoint              string          `json:"pushed_authorization_request_endpoint"`
			RequirePAR               bool            `json:"require_pushed_authorization_requests"`
			DPoPAlgs                 json.RawMessage `json:"dpop_signing_alg_values_supported"`
			RequestParamSupported    bool            `json:"request_parameter_supported"`
			RequestObjectSigningAlgs []string        `json:"request_object_signing_alg_values_supported"`
			RequireSignedRequestObj  bool            `json:"require_signed_request_object"`
		}
		check(t, json.NewDecoder(res.Body).Decode(&meta))
		res.Body.Close()
		if !slices.Contains(meta.GrantTypes, ax.GrantTypeDeviceCode) || !slices.Contains(meta.GrantTypes, ax.GrantTypeTokenExchange) {
			t.Fatalf("discovery missing device/exchange grant types: %v", meta.GrantTypes)
		}
		if meta.DeviceEndpoint != issuer+"/device/authorize" || meta.PAREndpoint != issuer+"/par" || !meta.RequirePAR {
			t.Fatalf("discovery device/PAR mismatch: %+v", meta)
		}
		if meta.DPoPAlgs != nil || !meta.RequestParamSupported || !meta.RequireSignedRequestObj || !slices.Contains(meta.RequestObjectSigningAlgs, ax.AlgES256) {
			t.Fatalf("proof-only mode must omit DPoP metadata and preserve JAR metadata: %+v", meta)
		}
	}

	// --- 2. RFC 9126 PAR + RFC 9101 JAR + token endpoint proof checks ---
	var userAccessToken, limitedToken string
	{
		state := oauth2.GenerateVerifier()
		nonce := oauth2.GenerateVerifier()
		verifier := oauth2.GenerateVerifier()
		challengeSum := sha256.Sum256([]byte(verifier))
		challenge := base64.RawURLEncoding.EncodeToString(challengeSum[:])

		// 2a. Raw GET /authorize without PAR request_uri must be rejected (RequirePAR=true).
		rawAuthRes, err := browser.Get(issuer + "/authorize?" + url.Values{
			"client_id":             {"fapi"},
			"response_type":         {"code"},
			"redirect_uri":          {callback},
			"scope":                 {"openid read"},
			"state":                 {state},
			"nonce":                 {nonce},
			"code_challenge":        {challenge},
			"code_challenge_method": {"S256"},
		}.Encode())
		check(t, err)
		rawAuthRes.Body.Close()
		if rawAuthRes.StatusCode != http.StatusBadRequest {
			t.Fatalf("RequirePAR failed: raw /authorize status=%d, want 400", rawAuthRes.StatusCode)
		}

		// 2b. Unsigned POST /par without JAR request object must be rejected (RequireJAR=true).
		status, _ := postForm("/par", "fapi", fapiSecret, "", url.Values{
			"response_type":         {"code"},
			"redirect_uri":          {callback},
			"scope":                 {"openid read"},
			"state":                 {state},
			"nonce":                 {nonce},
			"code_challenge":        {challenge},
			"code_challenge_method": {"S256"},
		})
		if status != http.StatusBadRequest {
			t.Fatalf("RequireJAR failed: unsigned /par status=%d, want 400", status)
		}

		// 2c. Signed JAR request object on POST /par returns 201 Created + request_uri.
		now := time.Now().Unix()
		jarJWT := signES256JWT(t, jarKey,
			map[string]any{"typ": "oauth-authz-req+jwt", "alg": ax.AlgES256, "kid": "jar-1"},
			map[string]any{
				"iss":                   "fapi",
				"aud":                   issuer,
				"iat":                   now,
				"exp":                   now + 120,
				"client_id":             "fapi",
				"response_type":         "code",
				"redirect_uri":          callback,
				"scope":                 "openid read",
				"state":                 state,
				"nonce":                 nonce,
				"code_challenge":        challenge,
				"code_challenge_method": "S256",
			},
		)
		for _, field := range []string{"scope", "response_type", "state", "redirect_uri", "unknown"} {
			status, body := postForm("/par", "fapi", fapiSecret, "", url.Values{"request": {jarJWT}, field: {"extra"}})
			var response struct {
				Error string `json:"error"`
			}
			if status != http.StatusBadRequest || json.Unmarshal(body, &response) != nil || response.Error != "invalid_request" {
				t.Errorf("JAR with outer %s: status=%d error=%q", field, status, response.Error)
			}
		}
		if status, _ := postForm("/par", "fapi", fapiSecret, "", url.Values{"request": {jarJWT, jarJWT}}); status != 400 {
			t.Errorf("duplicate request: status=%d", status)
		}
		if status, _ := postForm("/par", "fapi", fapiSecret, "", url.Values{"request": {jarJWT}, "client_id": {"fapi"}}); status != 201 {
			t.Errorf("matching client_id: status=%d", status)
		}
		status, body := postForm("/par", "fapi", fapiSecret, "", url.Values{"request": {jarJWT}})
		if status != http.StatusCreated {
			t.Fatalf("POST /par with JAR failed: status=%d body=%s", status, body)
		}
		var parResp struct {
			RequestURI string `json:"request_uri"`
			ExpiresIn  int64  `json:"expires_in"`
		}
		check(t, json.Unmarshal(body, &parResp))
		if !strings.HasPrefix(parResp.RequestURI, ax.PARRequestURIPrefix) || parResp.ExpiresIn <= 0 {
			t.Fatalf("unexpected PAR response: %+v", parResp)
		}

		// 2d. GET /authorize with PAR request_uri consumes it and renders consent.
		authURL := issuer + "/authorize?" + url.Values{"client_id": {"fapi"}, "request_uri": {parResp.RequestURI}}.Encode()
		res, err := browser.Get(authURL)
		check(t, err)
		res = follow(t, browser, res)
		var consent ax.FormPrompt
		check(t, json.NewDecoder(res.Body).Decode(&consent))
		res.Body.Close()
		if res.StatusCode != http.StatusOK || consent.ID == "" {
			t.Fatalf("GET /authorize with PAR request_uri failed: status=%d", res.StatusCode)
		}

		// 2e. Replaying the same PAR request_uri must fail with 400 (strict single-use).
		replayRes, err := browser.Get(authURL)
		check(t, err)
		replayRes.Body.Close()
		if replayRes.StatusCode != http.StatusBadRequest {
			t.Fatalf("PAR request_uri replay status=%d, want 400", replayRes.StatusCode)
		}

		// 2f. User approves consent -> 303 with authorization code.
		appReq, err := http.NewRequest(http.MethodPost, issuer+"/choose", strings.NewReader(url.Values{
			"id": {string(consent.ID)}, "csrf": {consent.CSRF}, "scope": consent.Scopes,
		}.Encode()))
		check(t, err)
		appReq.Header.Set("Origin", issuer)
		appReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		appRes, err := browser.Do(appReq)
		check(t, err)
		appRes.Body.Close()
		loc, err := appRes.Location()
		check(t, err)
		code := loc.Query().Get("code")
		if code == "" || loc.Query().Get("state") != state {
			t.Fatalf("unexpected approve redirect: %s", loc)
		}

		// 2g. POST /token without DPoP header must be rejected with 400 invalid_dpop_proof (RequireDPoP=true).
		tokenForm := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {code},
			"redirect_uri":  {callback},
			"code_verifier": {verifier},
		}
		status, body = postForm("/token", "fapi", fapiSecret, "", tokenForm)
		if status != http.StatusBadRequest || !strings.Contains(string(body), `"invalid_dpop_proof"`) {
			t.Fatalf("RequireDPoP failed: status=%d body=%s", status, body)
		}

		// 2h. POST /token with valid ES256 DPoP proof succeeds.
		dpop1 := makeES256DPoPProof(t, dpopKey, http.MethodPost, issuer+"/token", "jti-token-1")
		status, body = authenticatedPost("fapi", fapiSecret, dpop1, tokenForm)
		if status != http.StatusOK {
			t.Fatalf("POST /token with DPoP failed: status=%d body=%s", status, body)
		}
		var tokOut struct {
			AccessToken  string `json:"access_token"`
			TokenType    string `json:"token_type"`
			IDToken      string `json:"id_token"`
			RefreshToken string `json:"refresh_token"`
		}
		check(t, json.Unmarshal(body, &tokOut))
		if tokOut.AccessToken == "" || tokOut.IDToken == "" {
			t.Fatal("missing tokens after proof validation")
		}
		if !strings.EqualFold(tokOut.TokenType, "Bearer") {
			t.Fatalf("proof-only mode returned token_type %q", tokOut.TokenType)
		}
		userAccessToken = tokOut.AccessToken

		// Verify ID Token via OIDC discovery + JWKS.
		oidcCtx := oidc.ClientContext(t.Context(), httpClient)
		provider, err := oidc.NewProvider(oidcCtx, issuer)
		check(t, err)
		idTok, err := provider.Verifier(&oidc.Config{ClientID: "fapi"}).Verify(oidcCtx, tokOut.IDToken)
		check(t, err)
		if idTok.Subject != "alice" || idTok.Nonce != nonce {
			t.Fatalf("ID token mismatch: sub=%q nonce=%q", idTok.Subject, idTok.Nonce)
		}

		// 2i. Replaying the exact same DPoP proof (same jti) must be rejected with 400 invalid_dpop_proof.
		status, body = postForm("/token", "fapi", fapiSecret, dpop1, tokenForm)
		if status != http.StatusBadRequest || !strings.Contains(string(body), `"invalid_dpop_proof"`) {
			t.Fatalf("DPoP jti replay was not rejected: status=%d body=%s", status, body)
		}
		// Only the new access token loses openid. Its sibling and the
		// refresh grant retain the originally approved scopes.
		rotate := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokOut.RefreshToken}, "scope": {"read"}}
		proof := makeES256DPoPProof(t, dpopKey, http.MethodPost, issuer+"/token", "jti-refresh")
		status, body = authenticatedPost("fapi", fapiSecret, proof, rotate)
		var narrowed struct {
			Access  string `json:"access_token"`
			Refresh string `json:"refresh_token"`
			Scope   string `json:"scope"`
		}
		check(t, json.Unmarshal(body, &narrowed))
		if status != 200 || narrowed.Scope != "read" || narrowed.Access == "" || narrowed.Refresh == "" {
			t.Fatalf("refresh status %d", status)
		}
		inspect(narrowed.Access, "api", "fapi", "read")
		inspect(userAccessToken, "api", "fapi", "openid read")
		inspect(narrowed.Refresh, "api", "fapi", "openid read")
		req, err := http.NewRequest("GET", issuer+"/userinfo", nil)
		check(t, err)
		req.Header.Set("Authorization", "Bearer "+narrowed.Access)
		resp, err := httpClient.Do(req)
		check(t, err)
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatalf("UserInfo after dropping openid: %d", resp.StatusCode)
		}
		limitedToken = narrowed.Access
	}

	// --- 3. RFC 8693 Token Exchange (with fresh DPoP proofs) ---
	{
		form := url.Values{
			"grant_type":         {ax.GrantTypeTokenExchange},
			"subject_token":      {limitedToken},
			"subject_token_type": {ax.TokenTypeAccessToken},
			"audience":           {"downstream-api"},
			"scope":              {"read"},
		}
		// Commit #1 stores the proof; commit #2 publishes the exchange.
		store.failAt.Store(2)
		proof := makeES256DPoPProof(t, dpopKey, http.MethodPost, issuer+"/token", "lost-exchange")
		unknownCommit(postForm("/token", "fapi", fapiSecret, proof, form))
		proof = makeES256DPoPProof(t, dpopKey, http.MethodPost, issuer+"/token", "jti-ex-1")
		status, body := authenticatedPost("fapi", fapiSecret, proof, form)
		if status != http.StatusOK {
			t.Fatalf("RFC 8693 token exchange failed: status=%d body=%s", status, body)
		}
		var exOut struct {
			AccessToken     string `json:"access_token"`
			IssuedTokenType string `json:"issued_token_type"`
			ExpiresIn       int    `json:"expires_in"`
			Scope           string `json:"scope"`
		}
		check(t, json.Unmarshal(body, &exOut))
		if exOut.ExpiresIn <= 0 || exOut.ExpiresIn > 599 {
			t.Fatalf("exchange exceeded source lifetime: %d seconds", exOut.ExpiresIn)
		}
		if exOut.AccessToken == "" || exOut.IssuedTokenType != ax.TokenTypeAccessToken || exOut.Scope != "read" {
			t.Fatalf("unexpected token exchange response: %+v", exOut)
		}

		// A direct exchange has no actor. Two verified delegations retain
		// the audit chain. The fourth hop is rejected before policy runs.
		upstream := exOut.AccessToken
		children := []string{}
		for depth := 1; depth <= 3; depth++ {
			status, raw := postForm("/introspect", "downstream-api", "rs-secret", "", url.Values{"token": {upstream}})
			var claims struct {
				Active bool      `json:"active"`
				Act    *ax.Actor `json:"act"`
			}
			check(t, json.Unmarshal(raw, &claims))
			if status != 200 || !claims.Active {
				t.Fatalf("depth %d inactive", depth)
			}
			n := 0
			for a := claims.Act; a != nil; a = a.Act {
				n++
				if a.Subject != "alice" || a.ClientID != "fapi" {
					t.Fatal("unverified actor", a)
				}
			}
			if n != depth-1 {
				t.Fatalf("actor depth %d want %d", n, depth-1)
			}
			values := maps.Clone(form)
			values.Set("subject_token", upstream)
			values.Set("actor_token", userAccessToken)
			values.Set("actor_token_type", ax.TokenTypeAccessToken)
			proof := makeES256DPoPProof(t, dpopKey, http.MethodPost, issuer+"/token", rand.Text())
			status, raw = postForm("/token", "fapi", fapiSecret, proof, values)
			if depth == 3 {
				if status != 400 || !strings.Contains(string(raw), "invalid_grant") {
					t.Fatalf("over-depth status %d", status)
				}
				break
			}
			var child struct {
				Token string `json:"access_token"`
			}
			check(t, json.Unmarshal(raw, &child))
			if status != 200 || child.Token == "" {
				t.Fatalf("delegation failed, HTTP %d", status)
			}
			upstream = child.Token
			children = append(children, upstream)
		}
		verifyLifecycle(exOut.AccessToken, "downstream-api", "fapi", "tv", "api")
		for _, child := range children {
			inspect(child, "downstream-api", "", "")
		}
		for _, tc := range []struct{ key, value, want string }{
			{"scope", "openid", "access_denied"},
			{"scope", "", "invalid_scope"},
			{"scope", "read read", "invalid_scope"},
			{"audience", "forbidden-api", "access_denied"},
			{"resource", "other-api", "invalid_request"},
		} {
			values := maps.Clone(form)
			values.Set(tc.key, tc.value)
			proof = makeES256DPoPProof(t, dpopKey, http.MethodPost, issuer+"/token", rand.Text())
			status, body = postForm("/token", "fapi", fapiSecret, proof, values)
			if status != 400 || !strings.Contains(string(body), `"`+tc.want+`"`) {
				t.Errorf("exchange %s=%q: status %d, want %s", tc.key, tc.value, status, tc.want)
			}
		}
		verifyLifecycle(limitedToken, "api", "fapi", "tv", "downstream-api")
	}

	// --- 4. RFC 8628 Device Authorization Grant ---
	{
		store.failAt.Store(1)
		unknownCommit(postForm("/device/authorize", "tv", deviceSecret, "", url.Values{"scope": {"read"}}))
		status, body := postForm("/device/authorize", "tv", deviceSecret, "", url.Values{"scope": {"read write"}})
		if status != http.StatusOK {
			t.Fatalf("POST /device/authorize failed: status=%d body=%s", status, body)
		}
		var devResp struct {
			DeviceCode      string `json:"device_code"`
			UserCode        string `json:"user_code"`
			VerificationURI string `json:"verification_uri"`
			ExpiresIn       int64  `json:"expires_in"`
			Interval        int64  `json:"interval"`
		}
		check(t, json.Unmarshal(body, &devResp))
		if devResp.DeviceCode == "" || devResp.UserCode == "" || devResp.VerificationURI != issuer+"/device" {
			t.Fatalf("unexpected device_authorize response: %+v", devResp)
		}

		pollForm := url.Values{
			"grant_type":  {ax.GrantTypeDeviceCode},
			"device_code": {devResp.DeviceCode},
		}

		// 4a. First poll before user approval -> 400 authorization_pending.
		pollProof := makeES256DPoPProof(t, dpopKey, http.MethodPost, issuer+"/token", "jti-dev-1")
		if status, _ := postForm("/token", "fapi", fapiSecret, pollProof, pollForm); status != 400 {
			t.Fatalf("device ownership: %d", status)
		}
		status, body = authenticatedPost("tv", deviceSecret, pollProof, pollForm)
		if status != http.StatusBadRequest || !strings.Contains(string(body), `"authorization_pending"`) {
			t.Fatalf("device first poll: status=%d body=%s", status, body)
		}

		// 4b. Immediate second poll within interval -> 400 slow_down.
		status, body = postForm("/token", "tv", deviceSecret, makeES256DPoPProof(t, dpopKey, http.MethodPost, issuer+"/token", "jti-dev-2"), pollForm)
		if status != http.StatusBadRequest || !strings.Contains(string(body), `"slow_down"`) {
			t.Fatalf("device rapid poll: status=%d body=%s", status, body)
		}

		// The provider builds the device record from the stored request.
		offer, ok, err := devices.Lookup(t.Context(), devResp.UserCode)
		check(t, err)
		if !ok || offer.RequestID == "" || strings.Join(offer.Scopes, " ") != "read write" {
			t.Fatal("bad device offer")
		}
		if err := devices.Deny(t.Context(), devResp.UserCode, "stale"); !ax.IsDenied(err) {
			t.Fatal("stale device denial")
		}
		decision := f.DeviceDecision{
			UserCode:  devResp.UserCode,
			RequestID: offer.RequestID,
			Identity:  ax.Identity{Subject: "alice", SessionRef: ax.SessionRef(sessionRef), AuthTime: time.Now()},
		}
		limited.Store(true)
		if _, _, err := devices.Lookup(t.Context(), "bad"); !ax.IsDenied(err) {
			t.Fatalf("lookup not limited: %v", err)
		}
		if err := devices.Deny(t.Context(), devResp.UserCode, offer.RequestID); !ax.IsDenied(err) {
			t.Fatalf("denial not limited: %v", err)
		}
		limited.Store(false)
		for _, invalid := range [][]string{nil, {"read", "read"}, {"admin"}} {
			decision.Scopes = invalid
			if err := devices.Approve(t.Context(), decision); !ax.IsDenied(err) {
				t.Fatalf("invalid scopes %v: %v", invalid, err)
			}
		}
		decision.Scopes = []string{"read"}
		denyDevice.Store(true)
		if err := devices.Approve(t.Context(), decision); !ax.IsDenied(err) {
			t.Fatalf("policy denial: %v", err)
		}
		denyDevice.Store(false)
		check(t, devices.Approve(t.Context(), decision))
		if err := devices.Approve(t.Context(), decision); !ax.IsDenied(err) {
			t.Fatalf("decision replay: %v", err)
		}

		denyDevice.Store(true)
		status, body = postForm("/token", "tv", deviceSecret, makeES256DPoPProof(t, dpopKey, http.MethodPost, issuer+"/token", "jti-device-denied"), pollForm)
		denyDevice.Store(false)
		if status != 400 || !strings.Contains(string(body), "access_denied") {
			t.Fatalf("device policy denial: %d", status)
		}
		if err := scopedStore.View(t.Context(), func(r ax.Reader) error {
			_, err := r.Grant(t.Context(), ax.GrantID(fmt.Sprintf("%x", sha256.Sum256([]byte(devResp.DeviceCode)))))
			return err
		}); !errors.Is(err, ax.ErrNotFound) {
			t.Fatal("grant committed before policy approval")
		}

		// 4d. Poll after approval -> 200 OK with access_token and scope=read.
		status, body = postForm("/token", "tv", deviceSecret, makeES256DPoPProof(t, dpopKey, http.MethodPost, issuer+"/token", "jti-dev-3"), pollForm)
		if status != http.StatusOK {
			t.Fatalf("device approved poll failed: status=%d body=%s", status, body)
		}
		var devTok struct {
			AccessToken string `json:"access_token"`
			TokenType   string `json:"token_type"`
			Scope       string `json:"scope"`
		}
		check(t, json.Unmarshal(body, &devTok))
		if devTok.AccessToken == "" || devTok.TokenType != "Bearer" || devTok.Scope != "read" {
			t.Fatalf("unexpected device token response: %+v", devTok)
		}

		verifyLifecycle(devTok.AccessToken, "api", "tv", "fapi", "downstream-api")
		// 4e. Polling again after single-use redemption -> 400 expired_token.
		status, body = postForm("/token", "tv", deviceSecret, makeES256DPoPProof(t, dpopKey, http.MethodPost, issuer+"/token", "jti-dev-4"), pollForm)
		if status != http.StatusBadRequest || !strings.Contains(string(body), `"expired_token"`) {
			t.Fatalf("device replay poll: status=%d body=%s", status, body)
		}
		// Invalid legacy payloads must not be redeemed.
		status, body = postForm("/device/authorize", "tv", deviceSecret, "", url.Values{"scope": {"read"}})
		if status != 200 {
			t.Fatalf("device start: %d", status)
		}
		check(t, json.Unmarshal(body, &devResp))
		// Old records have no typed grant. Do not recover authority from their payload.
		key := fmt.Sprintf("dc/%x", sha256.Sum256([]byte(devResp.DeviceCode)))
		old, err := json.Marshal(map[string]any{"ClientID": "tv", "Status": ax.DeviceApproved, "Expires": time.Now().Add(time.Minute), "Payload": []byte("invalid")})
		check(t, err)
		check(t, scopedStore.Update(t.Context(), func(tx ax.Tx) error { return tx.StateTx().Set(t.Context(), key, old) }))
		pollForm.Set("device_code", devResp.DeviceCode)
		status, body = postForm("/token", "tv", deviceSecret, makeES256DPoPProof(t, dpopKey, http.MethodPost, issuer+"/token", "jti-device-invalid"), pollForm)
		if status != 400 || !strings.Contains(string(body), "expired_token") || strings.Contains(string(body), "access_token") {
			t.Fatalf("invalid device record: %d", status)
		}
	}

	// The machine grant has no user credentials. Only authenticated clients
	// can record a proof, and an accepted proof remains single-use.
	machine := url.Values{"grant_type": {"client_credentials"}, "scope": {"read"}}
	store.failAt.Store(1)
	unknownCommit(postForm("/token", "fapi", fapiSecret, makeES256DPoPProof(t, dpopKey, http.MethodPost, issuer+"/token", "lost-proof"), machine))
	proof := makeES256DPoPProof(t, dpopKey, http.MethodPost, issuer+"/token", "jti-machine")
	if status, _ := postForm("/token", "", "", proof, machine); status != 401 {
		t.Fatalf("machine auth: %d", status)
	}
	if status, _ := authenticatedPost("fapi", fapiSecret, proof, machine); status != 200 {
		t.Fatalf("machine token: %d", status)
	}
	if status, body := postForm("/token", "fapi", fapiSecret, proof, machine); status != 400 || !strings.Contains(string(body), "invalid_dpop_proof") {
		t.Fatal("machine proof reuse")
	}

	// Keep one unrevoked sibling as a control: only Cleanup sees the
	// advanced clock. The HTTP handler still uses the real clock.
	inspect(userAccessToken, "api", "fapi", "openid read")
	removed, err := scopedStore.DeleteExpired(t.Context(), time.Now().Add(2*time.Hour), 100)
	if err != nil || removed == 0 {
		t.Fatalf("cleanup: %d, %v", removed, err)
	}
	inspect(userAccessToken, "api", "", "")
	for token, audience := range revoked {
		inspect(token, audience, "", "")
	}
}
