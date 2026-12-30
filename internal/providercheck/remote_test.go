package providercheck_test

import (
	"context"
	"crypto"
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

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/memory"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Sign via an opaque callback. Verify the result through the advertised JWKS.
func TestRemoteSigning(t *testing.T) {
	for _, engine := range []string{"fosite", "zitadel"} {
		t.Run(engine, func(t *testing.T) {
			srv := httptest.NewUnstartedServer(nil)
			issuer := "https://" + srv.Listener.Addr().String()
			secret := oauth2.GenerateVerifier()
			priv, err := rsa.GenerateKey(rand.Reader, 2048)
			check(t, err)
			type traceKey struct{}
			var outage atomic.Bool
			key, err := ax.NewRemoteKey(ax.PublicKey{ID: "remote", Algorithm: ax.AlgRS256, Public: &priv.PublicKey}, func(ctx context.Context, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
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
			deps := ax.Dependencies{Store: memory.New(), KeySet: keys, Browser: ax.Browser{
				Login: ax.CurrentFunc(func(*http.Request) (ax.Identity, error) {
					return ax.Identity{Subject: "alice", SessionRef: "s", AuthTime: time.Now()}, nil
				}),
				Status: ax.StatusFunc(func(context.Context, string, string) (bool, error) { return true, nil }),
				Policy: ax.PolicyFunc(func(context.Context, ax.Access) (bool, error) { return true, nil }),
				UI:     testUI(nil),
			}}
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
			op, err := oidc.NewProvider(ctx, issuer)
			check(t, err)
			cfg := oauth2.Config{Endpoint: op.Endpoint(), ClientID: "web", ClientSecret: secret, RedirectURL: callback, Scopes: []string{"openid"}}
			cfg.Endpoint.AuthStyle = oauth2.AuthStyleInHeader
			v := oauth2.GenerateVerifier()
			issue := func() string {
				resp, err := client.Get(cfg.AuthCodeURL(oauth2.GenerateVerifier(), oidc.Nonce(oauth2.GenerateVerifier()), oauth2.S256ChallengeOption(v)))
				check(t, err)
				page := follow(t, client, resp)
				var prompt ax.Prompt
				check(t, json.NewDecoder(page.Body).Decode(&prompt))
				page.Body.Close()
				form := url.Values{"id": {prompt.ID}, "csrf": {prompt.CSRF}, "scope": {"openid"}}
				req, err := http.NewRequest("POST", issuer+"/choose", strings.NewReader(form.Encode()))
				check(t, err)
				req.Header.Set("Origin", issuer)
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
			id, err := op.Verifier(&oidc.Config{ClientID: "web"}).Verify(ctx, tok.Extra("id_token").(string))
			check(t, err)
			if id.Subject != "alice" || id.Issuer != issuer {
				t.Fatal("wrong identity")
			}
		})
	}
}
