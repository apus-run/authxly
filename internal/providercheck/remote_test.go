package providercheck_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	ax "github.com/apus-run/authxly"
	f "github.com/apus-run/authxly/contrib/fosite"
	"github.com/apus-run/authxly/storage/memory"
)

// Sign via an opaque callback. Verify the result through the advertised JWKS.
func TestRemoteSigning(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	check(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	for alg, priv := range map[string]crypto.Signer{ax.AlgRS256: rsaKey, ax.AlgES256: ecKey, ax.AlgEdDSA: edKey} {
		for _, engine := range []string{"fosite", "zitadel"} {
			for _, prefix := range []string{"", "/t/acme"} {
				t.Run(engine+"/"+alg+prefix, func(t *testing.T) {
					srv := httptest.NewUnstartedServer(nil)
					origin := "https://" + srv.Listener.Addr().String()
					issuer := origin + prefix
					secret := oauth2.GenerateVerifier()

					type traceKey struct{}
					var outage, keyOutage atomic.Bool
					key, err := ax.NewRemoteKey(ax.PublicKey{ID: "remote", Algorithm: alg, Public: priv.Public()}, func(ctx context.Context, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
						if ctx.Value(traceKey{}) != "token" {
							return nil, errors.New("missing token request context")
						}
						if outage.Load() {
							return nil, errors.New("secret KMS diagnostics")
						}
						return priv.Sign(rand.Reader, digest, opts)
					})
					check(t, err)
					keys, err := ax.NewRotatingKeySet(key)
					check(t, err)
					deps := setup{
						Config: ax.Config{
							Store:  memory.New(),
							Keys:   failingKeys{keys, func(operation string) bool { return operation == "jwks" && keyOutage.Load() }},
							Status: ax.StatusFunc(func(context.Context, ax.SessionRef, ax.SubjectID) (bool, error) { return true, nil }),
							Policy: ax.PolicyFunc(func(context.Context, ax.Access) (bool, error) { return true, nil }),
						},
						HTTP: f.Config{Browser: ax.Browser{
							Login: ax.CurrentFunc(func(*http.Request) (ax.Identity, error) {
								return ax.Identity{Subject: "alice", SessionRef: "s", AuthTime: time.Now()}, nil
							}),
							UI: testUI(nil),
						}},
					}
					srv.Config.Handler = build(t, engine, issuer, secret, deps, func(e ax.Endpoint, h http.Handler) http.Handler {
						if e != ax.EndpointToken {
							return h
						}
						return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
							h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), traceKey{}, "token")))
						})
					})
					srv.StartTLS()
					defer srv.Close()
					client := srv.Client()
					client.Jar = newPerOriginJar()
					client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
					ctx := oidc.ClientContext(t.Context(), client)
					keyOutage.Store(true)
					unavailable, err := client.Get(issuer + "/.well-known/openid-configuration")
					check(t, err)
					unavailable.Body.Close()
					if unavailable.StatusCode != 503 || unavailable.Header.Get("Cache-Control") != "no-store" {
						t.Errorf("key outage: HTTP %d, cache %q", unavailable.StatusCode, unavailable.Header.Get("Cache-Control"))
					}
					keyOutage.Store(false)
					op, err := oidc.NewProvider(ctx, issuer)
					check(t, err)
					cfg := oauth2.Config{Endpoint: op.Endpoint(), ClientID: "web", ClientSecret: secret, RedirectURL: callback, Scopes: []string{"openid"}}
					cfg.Endpoint.AuthStyle = oauth2.AuthStyleInHeader
					v := oauth2.GenerateVerifier()
					issue := func() string {
						resp, err := client.Get(cfg.AuthCodeURL(oauth2.GenerateVerifier(), oidc.Nonce(oauth2.GenerateVerifier()), oauth2.S256ChallengeOption(v)))
						check(t, err)
						page := follow(t, client, resp)
						var prompt ax.FormPrompt
						check(t, json.NewDecoder(page.Body).Decode(&prompt))
						page.Body.Close()
						if prompt.Action != prefix+"/choose" {
							t.Fatalf("form target %q", prompt.Action)
						}
						form := url.Values{"id": {string(prompt.ID)}, "csrf": {prompt.CSRF}, "scope": {"openid"}}
						req, err := http.NewRequest("POST", origin+prompt.Action, strings.NewReader(form.Encode()))
						check(t, err)
						req.Header.Set("Origin", origin)
						req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
						resp, err = client.Do(req)
						check(t, err)
						if engine == "zitadel" {
							resp = follow(t, client, resp)
						}
						resp.Body.Close()
						dest, err := resp.Location()
						check(t, err)
						return dest.Query().Get("code")
					}
					code := issue()
					outage.Store(true)
					tok, err := cfg.Exchange(ctx, code, oauth2.VerifierOption(v))
					var result *oauth2.RetrieveError
					if tok != nil || !errors.As(err, &result) || result.Response.StatusCode != 503 || strings.Contains(string(result.Body), "secret KMS diagnostics") || strings.Contains(string(result.Body), "access_token") {
						t.Fatalf("unexpected signing failure: %v", err)
					}
					outage.Store(false)
					// The native ZITADEL OP signs after publishing the code redemption.
					if engine == "zitadel" {
						code = issue()
					}
					tok, err = cfg.Exchange(ctx, code, oauth2.VerifierOption(v))
					check(t, err)
					id, err := op.Verifier(&oidc.Config{ClientID: "web", SupportedSigningAlgs: []string{alg}}).Verify(ctx, tok.Extra("id_token").(string))
					check(t, err)
					check(t, id.VerifyAccessToken(tok.AccessToken))
					if id.Subject != "alice" || id.Issuer != issuer {
						t.Fatal("wrong identity")
					}
				})
			}
		}
	}
}
