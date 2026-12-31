package fosite

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/internal/protocol"
	dbstore "github.com/apus-run/authxly/storage/db"
	"github.com/apus-run/authxly/storage/memory"
)

const callback = "https://rp.example.org/callback"

const second = "https://sign.example.org/callback"

type input struct {
	Cfg                       flowConfig
	Form, Auth, Fail, Barrier string
}
type result struct {
	Status, PID int
	Body        []byte
}

// Preserve View so the barrier and lost response apply only to write commits.
type probe struct {
	*dbstore.Store
	in input
}

func (p probe) Update(ctx context.Context, fn func(ax.Tx) error) error {
	in := p.in
	if in.Barrier != "" {
		must(os.WriteFile(fmt.Sprintf("%s/%d", in.Barrier, os.Getpid()), nil, 0600))
		for i := 0; i < 1500; i++ {
			files, e := os.ReadDir(in.Barrier)
			must(e)
			if len(files) >= 2 {
				break
			}
			if i == 1499 {
				panic("barrier timeout")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	err := p.Store.Update(ctx, fn)
	if err == nil && in.Fail == "lost" {
		return fmt.Errorf("response lost: %w", ax.ErrCommitUnknown)
	}
	return err
}

func exchange(in input) result {
	db := dbopen()
	defer db.Close()
	db.SetMaxOpenConns(1)
	_, e := db.Exec("select set_config('ax.fail',$1,false)", in.Fail)
	must(e)
	c := in.Cfg
	if in.Fail == "sign" {
		c.Key = nil
	}
	r := httptest.NewRequest("POST", c.Issuer+"/token", strings.NewReader(in.Form))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Authorization", in.Auth)
	w := httptest.NewRecorder()
	st := probe{pgStore(db), in}
	d := protocol.Host{
		Store: st,
		Browser: protocol.Browser{
			Status: ax.StatusFunc(func(context.Context, ax.SessionRef, ax.SubjectID) (bool, error) { return true, nil }),
			Policy: ax.PolicyFunc(func(context.Context, ax.Access) (bool, error) { return true, nil }),
		},
	}
	directory, err := ax.NewStaticClients(c.Clients...)
	must(err)
	d.ClientRegistry = directory
	if len(c.Key) > 0 {
		d.KeySet, err = ax.NewRSAKeySet(c.Key)
		must(err)
	}
	runtime := providerConfig{Issuer: c.Issuer, Audience: c.Audience, Secret: c.Secret, host: protocol.Host{ClientRegistry: directory}}
	_, token := runtime.tokenHandler(ledger.Ledger{Store: st, Issuer: c.Issuer, Registry: d.ClientRegistry}, d)
	token(w, r)
	return result{w.Code, os.Getpid(), w.Body.Bytes()}
}
func TestChild(t *testing.T) {
	if os.Getenv("CHILD_AX") != "yes" {
		return
	}
	var in input
	must(json.NewDecoder(os.Stdin).Decode(&in))
	must(json.NewEncoder(os.Stdout).Encode(exchange(in)))
}
func child(in input) result {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestChild$")
	cmd.Env = append(os.Environ(), "CHILD_AX=yes", "GORACE=atexit_sleep_ms=0")
	data, err := json.Marshal(in)
	must(err)
	cmd.Stdin = bytes.NewReader(data)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	must(err)
	var rr result
	must(json.NewDecoder(bytes.NewReader(out)).Decode(&rr))
	return rr
}
func TestFlow(t *testing.T) { db := setup(t); runFlow(t, db, pgStore(db)) }
func runFlow(t *testing.T, db *sql.DB, backend ax.Store) {
	t.Log("host", mode)
	h := makeHost()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	must(err)
	mux := http.NewServeMux()
	srv := httptest.NewTLSServer(ax.Wrap(mux))
	defer srv.Close()
	c := flowConfig{
		Audience: "api",
		Issuer:   srv.URL,
		Secret:   random(),
		Key:      x509.MarshalPKCS1PrivateKey(key),
		Clients: []ax.StaticClient{{
			Secret: random(),
			Client: ax.Client{
				Revision:     "v1",
				Enabled:      true,
				GrantTypes:   []ax.GrantType{ax.GrantTypeAuthorizationCode},
				Audiences:    []string{"api"},
				ID:           "web",
				RedirectURIs: []string{callback},
				Scopes:       []string{"openid", "profile", "read"},
			},
		}, {
			Secret: random(),
			Client: ax.Client{
				Revision:     "v1",
				Enabled:      true,
				GrantTypes:   []ax.GrantType{ax.GrantTypeAuthorizationCode},
				Audiences:    []string{"api"},
				ID:           "sign",
				RedirectURIs: []string{second},
				Scopes:       []string{"openid", "profile"},
			},
		}},
	}
	loginProof := random()
	mux.HandleFunc("POST /test-login", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("proof") != loginProof {
			w.WriteHeader(403)
			return
		}
		token := h.issue()
		http.SetCookie(w, &http.Cookie{Name: "op", Value: string(token), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		w.WriteHeader(204)
	})
	deps := protocol.Host{
		Store: backend,
		Claims: ax.ReadProfile(func(ctx context.Context, sub, _ string, _ []string) (ax.Profile, error) {
			return ax.Profile{Name: "Display " + sub}, ctx.Err()
		}),
		Browser: protocol.Browser{
			UI:     flowUI,
			Login:  h.login,
			Status: h,
			Policy: h.policy,
		},
	}
	invalid := c
	invalid.Clients = []ax.StaticClient{c.Clients[0], c.Clients[0]}
	if _, e := newFlow(invalid, deps); e == nil {
		t.Fatal("duplicate Client")
	}
	op, e := newFlow(c, deps)
	must(e)
	c.Clients[0].Scopes[0] = "changed-after-construction"
	mux.Handle("/", op)
	cl := srv.Client()
	cl.Jar, err = cookiejar.New(nil)
	must(err)
	login, err := cl.PostForm(srv.URL+"/test-login", url.Values{"proof": {loginProof}})
	must(err)
	login.Body.Close()
	if login.StatusCode != 204 {
		t.Fatal("login")
	}
	cl.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	ctx := oidc.ClientContext(context.Background(), cl)
	provider, err := oidc.NewProvider(ctx, srv.URL)
	must(err)
	cfg := oauth2.Config{ClientID: "web", ClientSecret: c.Clients[0].Secret, Endpoint: provider.Endpoint(), RedirectURL: callback, Scopes: []string{"openid", "profile"}}
	cfg.Endpoint.AuthStyle = oauth2.AuthStyleInHeader
	begin := func(bad bool) (input, string, string, string) {
		nonce, state, verifier := random(), random(), oauth2.GenerateVerifier()
		u := cfg.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier))
		if cfg.Scopes[0] == "read" {
			u = cfg.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier))
		}
		if bad {
			u += "&redirect_uri=https%3A%2F%2Fother.example.org"
		}
		r, e := http.NewRequest("GET", u, nil)
		must(e)

		res, e := cl.Do(r)
		must(e)
		defer res.Body.Close()
		if bad {
			if res.StatusCode != 400 || res.Header.Get("Location") != "" {
				t.Fatal("unsafe redirect")
			}
			return input{}, "", "", ""
		}
		target, e := res.Location()
		must(e)
		res, e = cl.Get(target.String())
		must(e)
		defer res.Body.Close()
		if res.StatusCode != 200 {
			t.Fatalf("interaction %d", res.StatusCode)
		}
		var prompt ax.FormPrompt
		must(json.NewDecoder(res.Body).Decode(&prompt))
		res = approve(t, cl, c, prompt)
		defer res.Body.Close()
		if res.StatusCode != 303 {
			t.Fatalf("authorize status %d", res.StatusCode)
		}
		loc, e := res.Location()
		must(e)
		q := loc.Query()
		if loc.Scheme+"://"+loc.Host+loc.Path != cfg.RedirectURL || q.Get("state") != state || q.Get("iss") != srv.URL || q.Get("code") == "" {
			t.Fatal("callback binding")
		}
		code := q.Get("code")
		v := url.Values{"grant_type": {"authorization_code"}, "redirect_uri": {cfg.RedirectURL}, "code": {code}, "code_verifier": {verifier}}
		r.SetBasicAuth(cfg.ClientID, cfg.ClientSecret)
		return input{Cfg: c, Form: v.Encode(), Auth: r.Header.Get("Authorization")}, code, nonce, verifier
	}
	begin(true)
	_, code, nonce, verifier := begin(false)
	c.Clients[0].Scopes[0] = "openid" // restore separate child-process fixture after copy test
	tok, err := cfg.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	must(err)
	if tok.AccessToken == "" || tok.RefreshToken != "" {
		t.Fatal("unexpected tokens")
	}
	raw := tok.Extra("id_token").(string)
	if t.Name() == "TestMemoryFlow" {
		verifyOverlap(t, c, deps, raw)
	}
	id, err := provider.Verifier(&oidc.Config{ClientID: "web", SupportedSigningAlgs: []string{"RS256"}}).Verify(ctx, raw)
	must(err)
	if id.Nonce != nonce || id.Subject != "alice" {
		t.Fatal("id mismatch")
	}
	if id.AccessTokenHash != "" {
		must(id.VerifyAccessToken(tok.AccessToken))
	}
	u, err := provider.UserInfo(ctx, oauth2.StaticTokenSource(tok))
	must(err)
	var profile struct{ Name string }
	must(u.Claims(&profile))
	if profile.Name != "Display alice" {
		t.Fatal("profile filter")
	}
	if u.Subject != id.Subject {
		t.Fatal("sub")
	}
	if db != nil {
		verifyReplica(t, db, tok.AccessToken, true)
	}
	t.Log("PASS simultaneous approval exactly one 303 + one 403, sequential duplicate rejected")
	t.Log("PASS login cookie, consent, CSRF, one-shot interaction")
	t.Log("PASS discovery, " + mode + ", redirect, S256, code, JWKS, verified ID token, nonce, UserInfo")
	base := cfg
	cfg.ClientID = "sign"
	cfg.ClientSecret = c.Clients[1].Secret
	cfg.RedirectURL = second
	_, codeB, nonceB, vB := begin(false)
	tokB, e := cfg.Exchange(ctx, codeB, oauth2.VerifierOption(vB))
	must(e)
	rawB := tokB.Extra("id_token").(string)
	idB, e := provider.Verifier(&oidc.Config{ClientID: "sign"}).Verify(ctx, rawB)
	must(e)
	if idB.Subject != id.Subject || idB.Nonce != nonceB || tokB.AccessToken == tok.AccessToken {
		t.Fatal("SSO binding")
	}
	if _, e = provider.Verifier(&oidc.Config{ClientID: "web"}).Verify(ctx, rawB); e == nil {
		t.Fatal("wrong audience")
	}
	// The RP hosts own independent cookies, not the OP.
	rpA := localRP(t, id.Subject)
	rpB := localRP(t, idB.Subject)
	rpA.end()
	if rpA.read() != "" || rpB.read() != idB.Subject {
		t.Fatal("local sessions coupled")
	}
	if _, e = provider.UserInfo(ctx, oauth2.StaticTokenSource(tokB)); e != nil {
		t.Fatal("RP local logout must not end OP")
	}
	t.Log("PASS distinct RP cookie jars, local A logout leaves B active")
	cfg = base
	cfg.Scopes = []string{"openid"}
	_, minimal, _, minimalV := begin(false)
	small, e := cfg.Exchange(ctx, minimal, oauth2.VerifierOption(minimalV))
	must(e)
	minimalInfo, e := provider.UserInfo(ctx, oauth2.StaticTokenSource(small))
	must(e)
	var minimalClaims map[string]any
	must(minimalInfo.Claims(&minimalClaims))
	if _, ok := minimalClaims["name"]; ok {
		t.Fatal("profile over-disclosure")
	}
	t.Log("PASS immutable client configuration, duplicate rejection, profile isolation")
	cfg.Scopes = []string{"read"}
	_, pure, _, pv := begin(false)
	oa, e := cfg.Exchange(ctx, pure, oauth2.VerifierOption(pv))
	must(e)
	if oa.Extra("id_token") != nil || oa.AccessToken == "" || oa.RefreshToken != "" {
		t.Fatal("pure OAuth")
	}
	if _, e = provider.UserInfo(ctx, oauth2.StaticTokenSource(oa)); e == nil {
		t.Fatal("OAuth-only userinfo")
	}
	cfg = base
	t.Log("PASS second RP SSO, distinct audience, pure OAuth without ID Token or UserInfo")
	if db == nil {
		return
	}
	in, k, _, _ := begin(false)
	bad := in
	v, _ := url.ParseQuery(in.Form)
	v.Set("code_verifier", oauth2.GenerateVerifier())
	bad.Form = v.Encode()
	if child(bad).Status != 400 {
		t.Fatal("wrong verifier")
	}
	for _, failure := range []string{"sign", "code", "token", "event", "commit"} {
		test := in
		test.Fail = failure
		if child(test).Status != 503 {
			t.Fatal(failure)
		}
		var clean bool
		must(db.QueryRow("select not used and not revoked and not exists(select 1 from ax_token where k=$1) and (select count(*) from ax_event where k=$1)=1 from ax_grant where k=$1", digest(k)).Scan(&clean))
		if !clean {
			t.Fatal("partial write", failure)
		}
	}
	if child(in).Status != 200 {
		t.Fatal("retry after rollback")
	}
	if child(bad).Status != 400 {
		t.Fatal("bad repeat")
	}
	var revoked bool
	must(db.QueryRow("select revoked from ax_grant where k=$1", digest(k)).Scan(&revoked))
	if revoked {
		t.Fatal("invalid proof caused revocation")
	}
	t.Log("PASS invalid verifier + signature, CAS, token, event, deferred commit rollback")
	lost, lc, _, _ := begin(false)
	lost.Fail = "lost"
	if child(lost).Status != 503 {
		t.Fatal("lost")
	}
	lost.Fail = ""
	if child(lost).Status != 400 {
		t.Fatal("lost retry")
	}
	assertReuse(t, db, lc)
	for range 10 {
		a, code, _, _ := begin(false)
		a.Barrier = t.TempDir()
		ch := make(chan result, 2)
		for range 2 {
			go func() { ch <- child(a) }()
		}
		x, y := <-ch, <-ch
		if x.PID == y.PID || x.Status+y.Status != 600 || x.Status == y.Status {
			t.Fatal("race", x.Status, y.Status)
		}
		assertReuse(t, db, code)
	}
	t.Log("PASS lost response, 10 two-process PostgreSQL exchange races, one issue + one reuse revocation per grant")
	a, cc, _, _ := begin(false)
	a.Barrier = t.TempDir()
	ch := make(chan result, 1)
	go func() { ch <- child(a) }()
	for i := 0; i < 1000; i++ {
		ls, e := os.ReadDir(a.Barrier)
		must(e)
		if len(ls) == 1 {
			break
		}
		if i == 999 {
			t.Fatal("no worker")
		}
		time.Sleep(10 * time.Millisecond)
	}
	var ref string
	must(db.QueryRow("select ref from ax_grant where k=$1", digest(cc)).Scan(&ref))
	stop(db, ref)
	must(os.WriteFile(a.Barrier+"/resume", nil, 0600))
	if (<-ch).Status != 400 || active(db, tok.AccessToken) {
		t.Fatal("fence")
	}
	must(h.logout(ctx, ref))
	if _, e := provider.UserInfo(ctx, oauth2.StaticTokenSource(tok)); e == nil {
		t.Fatal("still active")
	}
	verifyReplica(t, db, tok.AccessToken, false)
	t.Log("PASS standby parity for grants, token hashes, events, fences and inactive token")
	t.Log("PASS revoke-before-commit, revoke-after-issue and userinfo rejection")
}
func assertReuse(t *testing.T, db *sql.DB, code string) {
	t.Helper()
	var ok bool
	must(db.QueryRow("select used and revoked and (select count(*) from ax_token where k=$1)=1 and (select count(*) from ax_event where k=$1 and kind in ('issued','reuse'))=2 from ax_grant where k=$1", digest(code)).Scan(&ok))
	if !ok {
		t.Fatal("reuse invariant")
	}
}
func TestMemoryFlow(t *testing.T) { runFlow(t, nil, memory.New()) }

// flowConfig is serialized into a fresh process for the database restart tests.
type flowConfig struct {
	Issuer, Audience, Secret string
	Key                      []byte
	VerificationKeys         [][]byte
	Clients                  []ax.StaticClient
}

func newFlow(c flowConfig, h protocol.Host) (http.Handler, error) {
	clients, err := ax.NewStaticClients(c.Clients...)
	if err != nil {
		return nil, err
	}
	keys, err := ax.NewRSAKeySet(c.Key, c.VerificationKeys...)
	if err != nil {
		return nil, err
	}
	a, err := ax.New(ax.Config{
		Issuer:   c.Issuer,
		Audience: c.Audience,
		Clients:  clients,
		Store:    h.Store,
		Status:   h.Browser.Status,
		Policy:   h.Browser.Policy,
		Claims:   h.Claims,
		Keys:     keys,
	})
	if err != nil {
		return nil, err
	}
	return New(a, Config{Secret: c.Secret, Browser: ax.Browser{Login: h.Browser.Login, UI: h.Browser.UI}})
}
