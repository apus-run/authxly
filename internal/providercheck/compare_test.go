package providercheck_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	n "github.com/apus-run/authnly/core"
	ax "github.com/apus-run/authxly"
	f "github.com/apus-run/authxly/contrib/fosite"
	z "github.com/apus-run/authxly/contrib/zitadel"
	dbstore "github.com/apus-run/authxly/storage/db"
	"github.com/apus-run/authxly/storage/memory"
	"github.com/apus-run/authxly/storetest"
	"github.com/apus-run/authzly/core/policy"
	galadb "github.com/apus-run/gala/components/db"
	"github.com/coreos/go-oidc/v3/oidc"
	_ "github.com/lib/pq"
	s "github.com/zitadel/oidc/v3/example/server/storage"
	"github.com/zitadel/oidc/v3/pkg/op"
	"golang.org/x/oauth2"
	gormpg "gorm.io/driver/postgres"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const callback = "https://rp.example.org/callback"

func check(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func testClients(t *testing.T, secret string) ax.ClientRegistry {
	t.Helper()
	var entries []ax.StaticClient
	for _, id := range []string{"web", "sign"} {
		pw := secret
		if id == "sign" {
			pw = "b-" + secret
		}
		entries = append(entries, ax.StaticClient{Secret: pw, Client: ax.Client{ID: id, Revision: "v1", Enabled: true, GrantTypes: []ax.GrantType{ax.GrantTypeAuthorizationCode}, Audiences: []string{"api"}, Scopes: []string{"openid", "profile"}, RedirectURIs: []string{callback}}})
	}
	reg, err := ax.NewStaticClients(entries...)
	check(t, err)
	return reg
}
func registerSecret(t *testing.T, admin ax.Ledger, id, secret string) {
	t.Helper()
	hash, err := ax.HashClientSecret(secret)
	check(t, err)
	check(t, admin.SaveClientSecrets(t.Context(), id, []ax.ClientSecret{{ID: "current", Hash: hash}}))
}
func build(t *testing.T, name, issuer, secret string, deps ax.Dependencies, ds ...ax.Decorator) http.Handler {
	if deps.ClientRegistry == nil {
		deps.ClientRegistry = testClients(t, secret)
	}
	if name == "zitadel" {
		return buildZitadel(t, issuer, s.NewStorage(s.NewUserStore(issuer)), deps, ds...)
	}
	cfg := f.Config{Issuer: issuer, Audience: "api", Secret: oauth2.GenerateVerifier()}
	if deps.KeySet == nil {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		check(t, err)
		cfg.Key = x509.MarshalPKCS1PrivateKey(key)
	}
	h, e := f.New(cfg, deps)
	check(t, e)
	if len(ds) > 0 {
		wrapped, e := h.Decorate(ds...)
		check(t, e)
		return wrapped
	}
	return h
}
func buildZitadel(t *testing.T, issuer string, base op.Storage, deps ax.Dependencies, ds ...ax.Decorator) http.Handler {
	store, e := z.NewStorage(base, deps, "api")
	check(t, e)
	cfg := &op.Config{CodeMethodS256: true, CryptoKeyId: "test"}
	rand.Read(cfg.CryptoKey[:])
	var opts []op.Option
	if len(ds) > 0 {
		opts = append(opts,
			op.WithCustomAuthEndpoint(op.NewEndpoint("login2")),
			op.WithCustomKeysEndpoint(op.NewEndpoint("tenant/keys")),
			op.WithCustomTokenEndpoint(op.NewEndpoint("tenant/exchange")),
		)
	}
	p, e := op.NewProvider(cfg, store, op.StaticIssuer(issuer), opts...)
	check(t, e)
	l := op.NewIssuerInterceptor(p.IssuerFromRequest).HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		reject := func(err error, status int) {
			if !ax.IsDenied(err) {
				status = http.StatusServiceUnavailable
			}
			w.WriteHeader(status)
		}
		showConsent := func(id string) {
			v, err := store.Inspect(r.Context(), id)
			if err != nil {
				reject(err, 401)
				return
			}
			deps.Consent(w, r, v)
		}
		if r.Method == "GET" {
			id := r.URL.Query().Get("authRequestID")
			if deps.BeginLogin != nil {
				login, pending, err := store.InspectLogin(r.Context(), id)
				if err != nil {
					reject(err, 401)
					return
				}
				if pending {
					deps.BeginLogin(w, r, login)
					return
				}
			}
			showConsent(id)
			return
		}
		if r.Method != "POST" || r.Header.Get("Origin") != issuer {
			w.WriteHeader(403)
			return
		}
		id, csrf := r.PostFormValue("id"), r.PostFormValue("csrf")
		if deps.BeginLogin != nil && r.PostFormValue("action") == "resume" {
			if err := store.CompleteLogin(r.Context(), id); err != nil {
				reject(err, 401)
				return
			}
			showConsent(id)
			return
		}
		if r.PostFormValue("decision") == "deny" {
			dest, err := store.Deny(r.Context(), id, csrf)
			if err != nil {
				reject(err, 403)
				return
			}
			http.Redirect(w, r, dest, 303)
			return
		}
		if err := store.Confirm(r.Context(), id, csrf); err != nil {
			reject(err, 401)
			return
		}
		http.Redirect(w, r, op.AuthCallbackURL(p)(r.Context(), id), 302)
	})
	login := http.StripPrefix("/login", l)
	var h http.Handler
	if len(ds) == 0 {
		h, e = z.New(p, login)
	} else {
		h, e = z.NewDecorated(p, login, ds...)
	}
	check(t, e)
	return store.Browser(h)
}

// Simulate a lost commit acknowledgement after the in-memory write.
type ackStore struct {
	ax.Store
	failAt atomic.Int32
}

func (s *ackStore) Update(ctx context.Context, fn func(ax.Tx) error) error {
	if err := s.Store.Update(ctx, fn); err != nil {
		return err
	}
	if s.failAt.Load() > 0 && s.failAt.Add(-1) == 0 {
		return errors.Join(ax.ErrCommitUnknown, ax.ErrDenied)
	}
	return nil
}

func TestCompare(t *testing.T) {
	for _, name := range []string{"fosite", "zitadel"} {
		modes := []string{"handler", "typed", "handler-invalid", "typed-invalid", "logout", "policy", "concurrent", "before-exchange", "rollback", "retry", "lost-ack", "policy-before", "layers", "compose", "deny", "services", "manage", "revision", "external-revision"}
		if name == "zitadel" {
			modes = append(modes, "lost-ack-cleanup")
		}
		for _, mode := range modes {
			t.Run(name+"/"+mode, func(t *testing.T) {
				h := makeHost()
				exercise(t, name, mode, h, h.issue(), memory.New(), nil)
			})
		}
	}
}
func TestShared(t *testing.T) {
	t.Run("memory", func(t *testing.T) { shared(t, memory.New()) })
	if os.Getenv("AX_TEST") == "temporary" && os.Getenv("PGHOST") == "127.0.0.1" && os.Getenv("PGPORT") == "55439" {
		t.Run("postgres", func(t *testing.T) {
			db, e := sql.Open("postgres", "sslmode=disable")
			check(t, e)
			defer db.Close()
			p, e := galadb.NewDB(gormpg.New(gormpg.Config{Conn: db}))
			check(t, e)
			st := dbstore.New(p)
			check(t, st.Migrate(t.Context()))
			shared(t, st)
			peer, e := sql.Open("postgres", "sslmode=disable")
			check(t, e)
			defer peer.Close()
			pp, e := galadb.NewDB(gormpg.New(gormpg.Config{Conn: peer}))
			check(t, e)
			other := dbstore.New(pp)
			for _, name := range []string{"fosite", "zitadel"} {
				host := makeHost()
				exercise(t, name, "services", host, host.issue(), st, nil)
				ns := ax.Namespace(other, name)
				if _, e := ax.Get(t.Context(), ns, "expiry/t/tail"); e != nil {
					t.Fatal(e)
				}
			}
		})
	}
}
func shared(t *testing.T, db ax.Store) {
	h := makeHost()
	session := h.issue()
	var probes []func() error
	for _, name := range []string{"fosite", "zitadel"} {
		exercise(t, name, "shared", h, session, db, &probes)
		exercise(t, name, "manage", h, session, ax.Namespace(db, "second-tenant"), nil)
		t.Log("tenant management", name)
	}
	if len(probes) != 2 {
		t.Fatal("missing provider")
	}
	for _, probe := range probes {
		check(t, probe())
	}
	check(t, h.manager.Logout(t.Context(), session))
	for _, probe := range probes {
		if probe() == nil {
			t.Fatal("logout not propagated")
		}
	}
}
func exercise(t *testing.T, name, mode string, host *host, session n.TokenValue, db ax.Store, probes *[]func() error) {
	deps := ax.Dependencies{Store: ax.Namespace(db, name), Login: host.login, Status: host, Policy: host.policy, Consent: func(w http.ResponseWriter, _ *http.Request, v ax.Consent) { json.NewEncoder(w).Encode(v) }}
	if mode == "services" || mode == "manage" {
		deps.ResourceAuth = resource
	}
	admin := ax.Ledger{Store: deps.Store}
	if mode == "external-revision" {
		admin.Store = memory.New()
		mode = "revision"
	}
	refs := make(chan string, 8)
	var view ax.ClientView
	var lost *ackStore
	if strings.HasPrefix(mode, "lost-ack") {
		lost = &ackStore{Store: deps.Store}
		deps.Store = lost
	}
	var retries atomic.Int32
	if mode == "retry" {
		deps.Store = storetest.RetryOnce(deps.Store, func() error { retries.Add(1); return nil })
	}
	if mode == "retry" || mode == "manage" || mode == "revision" {
		deps.GrantIssued = func(_ context.Context, k string, _ ax.Access) { refs <- k }
	}
	if mode == "manage" || mode == "revision" {
		var err error
		view, err = admin.SaveClient(t.Context(), ax.ClientView{GrantTypes: []ax.GrantType{ax.GrantTypeAuthorizationCode}, ID: "web", Enabled: true, RedirectURIs: []string{callback}, Scopes: []string{"openid", "profile"}, Audiences: []string{"api"}})
		check(t, err)
	}
	var armed atomic.Bool
	if mode == "rollback" {
		// Fail the final issuance event after the token and grant writes.
		deps.Store = faultStore{deps.Store, func(key string) bool {
			return strings.HasSuffix(key, "/issued") && armed.CompareAndSwap(true, false)
		}}
	}
	srv := httptest.NewUnstartedServer(nil)
	issuer := "https://" + srv.Listener.Addr().String()
	secret := oauth2.GenerateVerifier()
	if mode == "manage" || mode == "revision" {
		registerSecret(t, admin, "web", secret)
		deps.ClientRegistry = admin
	}
	var calls atomic.Int64
	var tr trace
	var ds []ax.Decorator
	if mode == "layers" {
		ds = tr.layers()
	} else if mode == "compose" {
		ds = []ax.Decorator{tr.compose}
	}
	h := ax.Wrap(build(t, name, issuer, secret, deps, ds...), func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); next.ServeHTTP(w, r) })
	})
	srv.Config.Handler = h
	srv.StartTLS()
	t.Cleanup(srv.Close)
	cl := srv.Client()
	cl.Jar, _ = cookiejar.New(nil)
	origin, _ := url.Parse(issuer)
	cl.Jar.SetCookies(origin, []*http.Cookie{{Name: "op", Value: string(session), Path: "/", Secure: true}})
	cl.Timeout = 5 * time.Second
	cl.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	ctx := oidc.ClientContext(t.Context(), cl)
	p, e := oidc.NewProvider(ctx, issuer)
	check(t, e)
	var meta metadata
	check(t, p.Claims(&meta))
	ids := []string{"web"}
	if mode == "services" || mode == "manage" {
		if meta.Inspect == "" || meta.Revoke == "" {
			t.Fatal("missing discovery")
		}
		ids = append(ids, "sign")
	} else if meta.Inspect != "" || meta.Revoke != "" {
		t.Fatal("disabled endpoints advertised")
	}
	var first *oauth2.Token
	if mode == "manage" {
		ids = []string{"web", "web", "web", "web"}
	} else if mode == "revision" {
		ids = []string{"web", "web"}
	}
	var old []*oauth2.Token
	for i, clientID := range ids {
		password := secret
		if clientID == "sign" {
			password = "b-" + secret
		}
		cfg := oauth2.Config{ClientID: clientID, ClientSecret: password, Endpoint: p.Endpoint(), RedirectURL: callback, Scopes: []string{"openid", "profile"}}
		cfg.Endpoint.AuthStyle = oauth2.AuthStyleInHeader
		state, nonce, v := oauth2.GenerateVerifier(), oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
		r, e := cl.Get(cfg.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(v)))
		check(t, e)
		deny := func(endpoint string, v ax.Consent) {
			for i := 0; i < 2; i++ {
				req, e := http.NewRequest("POST", endpoint, strings.NewReader(url.Values{"id": {v.ID}, "csrf": {v.CSRF}, "decision": {"deny"}}.Encode()))
				check(t, e)
				req.Header.Set("Origin", issuer)
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				res, e := cl.Do(req)
				check(t, e)
				res.Body.Close()
				if i == 1 {
					if res.StatusCode != 403 || res.Header.Get("Location") != "" {
						t.Fatal("repeated denial")
					}
					return
				}
				u, e := res.Location()
				check(t, e)
				if res.StatusCode != 303 || u.Scheme+"://"+u.Host+u.Path != callback || u.Query().Get("error") != "access_denied" || u.Query().Get("state") != state || u.Query().Has("code") {
					t.Fatal("denial response")
				}
			}
		}
		endpoint := issuer + "/approve"
		var requestID string
		if name == "zitadel" {
			u, err := r.Location()
			check(t, err)
			if u.Path != "/login/username" || "https://"+u.Host != issuer {
				t.Fatal("unexpected login route")
			}
			r.Body.Close()
			requestID, endpoint = u.Query().Get("authRequestID"), issuer+u.Path
			r, e = cl.Get(u.String())
			check(t, e)
		}
		var consent ax.Consent
		check(t, json.NewDecoder(r.Body).Decode(&consent))
		r.Body.Close()
		if consent.ID == "" || consent.CSRF == "" || consent.Subject != "alice" || consent.ClientID != clientID || (name == "zitadel" && consent.ID != requestID) {
			t.Fatal("bad consent")
		}
		if mode == "deny" {
			deny(endpoint, consent)
			return
		}
		approve := func(csrf string) *http.Response {
			post, err := http.NewRequest("POST", endpoint, strings.NewReader(url.Values{"id": {consent.ID}, "csrf": {csrf}}.Encode()))
			check(t, err)
			post.Header.Set("Origin", issuer)
			post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			res, err := cl.Do(post)
			check(t, err)
			res.Body.Close()
			return res
		}
		if name == "zitadel" && approve("wrong").StatusCode != 401 {
			t.Fatal("csrf")
		}
		if mode == "revision" && i == 0 {
			// A09: change only the revision after rendering. All client
			// permissions and the browser session remain valid.
			updated, err := admin.SaveClient(ctx, view)
			check(t, err)
			if updated.Revision == view.Revision {
				t.Fatal("revision did not advance")
			}
			stale := approve(consent.CSRF)
			if (stale.StatusCode != 401 && stale.StatusCode != 403) || stale.Header.Get("Location") != "" || len(refs) != 0 {
				t.Fatalf("stale consent: status=%d grants=%d", stale.StatusCode, len(refs))
			}
			continue // A fresh interaction must complete the full exchange.
		}
		r = approve(consent.CSRF)
		if name == "zitadel" {
			u, err := r.Location()
			check(t, err)
			if "https://"+u.Host != issuer {
				t.Fatal("callback issuer")
			}
			r, e = cl.Get(u.String())
			check(t, e)
			r.Body.Close()
		}
		u, e := r.Location()
		check(t, e)
		q := u.Query()
		if "https://"+u.Host+u.Path != callback || q.Get("state") != state || q.Get("code") == "" {
			t.Fatal("callback mismatch", q.Get("error"))
		}
		if mode == "before-exchange" {
			check(t, host.manager.Logout(ctx, session))
			if token, err := cfg.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(v)); err == nil || token != nil {
				t.Fatal("logout ignored")
			}
			return
		}
		if mode == "policy-before" {
			check(t, host.engine.ReplacePolicySet("tenant", policy.Set{}))
			if token, err := cfg.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(v)); err == nil || token != nil {
				t.Fatal("policy ignored")
			}
			return
		}
		if lost != nil {
			if mode == "lost-ack-cleanup" {
				lost.failAt.Store(2)
			} else {
				lost.failAt.Store(1)
			}
			token, err := cfg.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(v))
			var re *oauth2.RetrieveError
			if token != nil || !errors.As(err, &re) || lost.failAt.Load() != 0 {
				t.Fatal("lost acknowledgement did not fail the token exchange")
			}
			if re.Response.StatusCode != 503 || strings.Contains(string(re.Body), "access_token") || strings.Contains(string(re.Body), "id_token") {
				t.Errorf("expected 503 without credentials, got %d", re.Response.StatusCode)
			}
			if token, err := cfg.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(v)); token != nil || !errors.As(err, &re) || re.ErrorCode != "invalid_grant" {
				t.Fatal("code remained usable after lost acknowledgement")
			}
			issued := 0
			_, err = admin.DeliverEvents(ctx, 10, func(_ context.Context, e ax.Event) error {
				if e.Kind == ax.EventCodeExchanged {
					issued++
				}
				return nil
			})
			check(t, err)
			if issued != 1 {
				t.Fatalf("want one exchange event, got %d", issued)
			}
			return
		}
		if mode == "rollback" {
			armed.Store(true)
			if token, err := cfg.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(v)); err == nil || token != nil || armed.Load() || strings.Contains(err.Error(), string(unavailable)) {
				t.Fatal("transaction failure not observed")
			}
		}
		if mode == "concurrent" {
			results := make(chan bool, 2)
			for range 2 {
				go func() {
					tok, e := cfg.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(v))
					results <- e == nil && tok != nil
				}()
			}
			if <-results == <-results {
				t.Fatal("expected exactly one success")
			}
			return
		}
		if mode == "layers" {
			tr.want(t, "")
			if name == "zitadel" && cfg.Endpoint.TokenURL != issuer+"/tenant/exchange" {
				t.Fatal("custom path")
			}
			denied, err := cfg.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(v))
			var re *oauth2.RetrieveError
			if denied != nil || !errors.As(err, &re) || re.Response.StatusCode != 503 || re.ErrorCode != "temporarily_unavailable" {
				t.Fatal("gate failed")
			}
			tr.want(t, "A!/A")
		}
		correct := v
		var tok *oauth2.Token
		if strings.HasSuffix(mode, "invalid") {
			v = oauth2.GenerateVerifier()
		}
		if strings.HasPrefix(mode, "typed") {
			var api exchanger = bridge{h, cfg}
			tok, e = api.Token(ctx, grant{q.Get("code"), v})
		} else {
			tok, e = cfg.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(v))
		}
		if strings.HasSuffix(mode, "invalid") {
			var re *oauth2.RetrieveError
			if tok != nil || !errors.As(e, &re) || re.Response.StatusCode != 400 || re.ErrorCode != "invalid_grant" {
				t.Fatalf("expected protocol error, got %T", e)
			}
			t.Log(re.ErrorCode)
			tok, e = cfg.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(correct))
		}
		check(t, e)
		raw, _ := tok.Extra("id_token").(string)
		id, e := p.Verifier(&oidc.Config{ClientID: clientID}).Verify(ctx, raw)
		check(t, e)
		if id.Nonce != nonce || id.Subject == "" {
			t.Fatal("claims")
		}
		ui, e := p.UserInfo(ctx, oauth2.StaticTokenSource(tok))
		check(t, e)
		if id.Subject != "alice" || ui.Subject != id.Subject || calls.Load() < 5 {
			t.Fatal("userinfo or wrapper")
		}
		if mode == "retry" {
			if retries.Load() < 3 || len(refs) != 1 {
				t.Fatalf("retries=%d grant notifications=%d", retries.Load(), len(refs))
			}
			var events []string
			_, err := admin.DeliverEvents(ctx, 10, func(_ context.Context, event ax.Event) error {
				events = append(events, event.Kind)
				return nil
			})
			check(t, err)
			if !slices.Equal(events, []string{ax.EventInteractionStarted, ax.EventGrantApproved, ax.EventCodeExchanged}) {
				t.Fatalf("unexpected events after retries: %v", events)
			}
		}
		if mode == "revision" && len(refs) != 1 {
			t.Fatalf("expected one fresh grant, got %d", len(refs))
		}
		if mode == "manage" {
			assertActive := func(x *oauth2.Token, want bool) {
				req, err := http.NewRequest("POST", meta.Inspect, strings.NewReader(url.Values{"token": {x.AccessToken}}.Encode()))
				check(t, err)
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.SetBasicAuth("rs", "resource-test")
				res, err := cl.Do(req)
				check(t, err)
				defer res.Body.Close()
				var result struct{ Active *bool }
				check(t, json.NewDecoder(res.Body).Decode(&result))
				_, err = p.UserInfo(ctx, oauth2.StaticTokenSource(x))
				if res.StatusCode != 200 || result.Active == nil || *result.Active != want || (err == nil) != want {
					t.Fatalf("iteration %d expected active=%v", i, want)
				}
			}
			assertActive(tok, true)
			var ref string
			select {
			case ref = <-refs:
			default:
				t.Fatal("missing grant")
			}
			switch i {
			case 0:
				for range 2 {
					check(t, admin.RevokeGrant(ctx, ref))
				}
			case 1:
				for _, on := range []bool{false, true} {
					view.Enabled = on
					view, e = admin.SaveClient(ctx, view)
					check(t, e)
					assertActive(tok, false)
				}
			case 2:
				for _, on := range []bool{false, true} {
					check(t, admin.SetSubjectEnabled(ctx, id.Subject, on))
					assertActive(tok, false)
				}
			}
			if i < 3 {
				old = append(old, tok)
			}
			for _, x := range old {
				assertActive(x, false)
			}
		}
		if mode == "services" {
			if first == nil {
				first = tok
				continue
			}
			services(t, ctx, cl, p, meta, secret, first, tok, func() { check(t, host.manager.Logout(ctx, session)) })
		}
		if mode == "layers" {
			tr.want(t, "A!/AAB/B/AU")
		} else if mode == "compose" {
			tr.want(t, "DATKU")
		}
		if probes != nil {
			*probes = append(*probes, func() error { _, err := p.UserInfo(ctx, oauth2.StaticTokenSource(tok)); return err })
		}
		if mode == "logout" || mode == "policy" {
			if mode == "logout" {
				check(t, host.manager.Logout(ctx, session))
			} else {
				check(t, host.engine.ReplacePolicySet("tenant", policy.Set{}))
			}
			if _, err := p.UserInfo(ctx, oauth2.StaticTokenSource(tok)); err == nil {
				t.Fatal("stale session or policy")
			}
		}

	}

}

// Experimental in-process capability, limited to confidential Basic clients.
type grant struct{ code, verifier string }
type exchanger interface {
	Token(context.Context, grant) (*oauth2.Token, error)
}
type bridge struct {
	handler http.Handler
	cfg     oauth2.Config
}

func (b bridge) Token(ctx context.Context, g grant) (*oauth2.Token, error) {
	form := url.Values{"grant_type": {"authorization_code"}, "code": {g.code}, "code_verifier": {g.verifier}, "redirect_uri": {b.cfg.RedirectURL}}
	req := httptest.NewRequestWithContext(ctx, "POST", b.cfg.Endpoint.TokenURL, strings.NewReader(form.Encode()))
	req.SetBasicAuth(b.cfg.ClientID, b.cfg.ClientSecret)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	b.handler.ServeHTTP(w, req)
	if w.Code != 200 {
		var payload struct {
			Code string `json:"error"`
		}
		if err := json.NewDecoder(w.Body).Decode(&payload); err != nil {
			return nil, err
		}
		return nil, &oauth2.RetrieveError{Response: w.Result(), ErrorCode: payload.Code}
	}
	var data struct {
		Access string `json:"access_token"`
		ID     string `json:"id_token"`
		Kind   string `json:"token_type"`
	}
	if e := json.NewDecoder(w.Body).Decode(&data); e != nil {
		return nil, e
	}
	if data.Access == "" {
		return nil, io.ErrUnexpectedEOF
	}
	return (&oauth2.Token{AccessToken: data.Access, TokenType: data.Kind}).WithExtra(map[string]any{"id_token": data.ID}), nil
}
