package consumer

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/contrib/fosite"
	"github.com/apus-run/authxly/contrib/oidcclient"
	db "github.com/apus-run/authxly/storage/db"
	galadb "github.com/apus-run/gala/components/db"
	"golang.org/x/oauth2"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

const callback = "https://rp.example/callback"

// Private test artifacts live only in the temporary host directory.
type credentials struct {
	Access         string `json:"access_token"`
	Refresh        string `json:"refresh_token"`
	Machine        string
	Device         string `json:"device_code"`
	PAR            string `json:"request_uri"`
	Code, Verifier string
}

type handoff struct {
	Secret, Protocol, Revision, EventID, JobID string
	SigningKey                                 []byte
	Old, New                                   credentials
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestCutover(t *testing.T) {
	ctx := t.Context()
	phase := os.Getenv("AX_PHASE")
	part := os.Getenv("AX_PARTITION")
	if part == "" {
		t.Fatal("run check_consumer.py --migration in a disposable directory")
	}
	p, err := galadb.NewDB(sqlite.Open(part+".db"), &gorm.Config{Logger: logger.Discard})
	check(t, err)
	t.Cleanup(func() { _ = p.Close() })
	s := db.New(p)
	if phase == "init" {
		check(t, s.Migrate(ctx))
		return
	}
	if phase == "seed" {
		check(t, s.Migrate(ctx))
	}
	l := ax.Ledger{Store: s, Issuer: issuer}
	// Only exercise these on disposable copies of the frozen new partition.
	if phase == "deferred" || phase == "dead" {
		check(t, ax.Ready(ctx, s, "new-frozen"))
		admin, err := ax.NewAdmin(issuer, s)
		check(t, err)
		policy := ax.RetryPolicy{InitialDelay: time.Minute}
		if phase == "dead" {
			policy.MaxAttempts = 1
		}
		failed := errors.New("temporary consumer failure")
		w, err := admin.Worker(ax.WorkerConfig{BatchSize: 1, Retry: policy,
			Deliver: func(context.Context, ax.Event) error { return failed },
		})
		check(t, err)
		report, err := w.RunOnce(ctx)
		if !errors.Is(err, failed) || report.Events != 0 || report.Retried+report.Dead != 1 ||
			(phase == "dead") != (report.Dead == 1) {
			t.Fatalf("unexpected %s outcome: %+v %v", phase, report, err)
		}
		return
	}
	if phase == "reject-stale" {
		if !errors.Is(ax.Ready(ctx, s, "new-frozen"), ax.ErrConflict) {
			t.Fatal("stale partition passed readiness")
		}
		return
	}
	state, user := loadState(t, l, phase)
	h := newHost(t, l, state, user)
	switch phase {
	case "seed":
		state.Old = h.issue(t)
		h.active(t, state.Old, true)
		prepareHandoff(t, l, &state)
		check(t, ax.Checkpoint(ctx, s, "", "frozen"))
	case "trial":
		h.rejectOld(t, state.Old)
		verifySessions(t, l, true)
		return
	case "rollback":
		check(t, ax.Ready(ctx, s, "frozen"))
		h.active(t, state.Old, true)
		verifySessions(t, l, true)
		check(t, ax.Checkpoint(ctx, s, "frozen", "retired"))
		return
	case "live":
		check(t, ax.Checkpoint(ctx, s, "", "live"))
		h.rejectOld(t, state.Old)
		verifySessions(t, l, true)
		resumeWork(t, l, state)
		state.New = h.issue(t)
		h.active(t, state.New, true)
		check(t, l.RevokeSession(ctx, h.session))
		pending, err := l.LogoutPending(ctx, h.session)
		check(t, err)
		if !pending {
			t.Fatal("administrative logout missing before handoff")
		}
		check(t, update(ctx, s, func(tx ax.Tx) error { return tx.StateTx().Set(ctx, "effect/cutover", []byte("accepted")) }))
		check(t, ax.Checkpoint(ctx, s, "live", "new-frozen"))
	case "recover":
		check(t, ax.Checkpoint(ctx, s, "", "recovered"))
		h.rejectOld(t, state.Old)
		h.rejectOld(t, state.New)
		verifySessions(t, l, false)
		resumeLogout(t, l, "active", "")
		if err := update(ctx, s, func(tx ax.Tx) error {
			if v, err := tx.State().Get(ctx, "effect/cutover"); err != nil || string(v) != "accepted" {
				return errors.New("latest effect lost")
			}
			got, err := tx.State().Get(ctx, "effect/"+state.EventID)
			if err != nil || string(got) != "once" {
				return errors.New("missing business effect")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		check(t, ax.UpdateOnce(ctx, s, state.EventID, func(ax.Tx) error { return errors.New("duplicate business effect") }))
		verifyCompletion(t, l)
		h.session = "fresh"
		h.active(t, h.issue(t), true)
		return
	default:
		t.Fatal("unexpected phase")
	}
	data, err := json.Marshal(state)
	check(t, err)
	check(t, os.WriteFile("state.json", data, 0600))
}

func loadState(t *testing.T, l ax.Ledger, phase string) (handoff, string) {
	ctx := t.Context()
	var state handoff
	linker := oidcclient.StoreLinker{Store: l.Store}
	ext := oidcclient.ExternalIdentity{Issuer: "https://upstream.example", Subject: "account"}
	if phase == "seed" {
		state.Secret = rand.Text() + rand.Text()
		state.Protocol = rand.Text() + rand.Text()
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		check(t, err)
		state.SigningKey = x509.MarshalPKCS1PrivateKey(key)
		web, err := l.SaveClient(ctx, registration())
		check(t, err)
		state.Revision = web.Revision
		hash, err := ax.HashClientSecret(state.Secret)
		check(t, err)
		check(t, l.SaveClientSecrets(ctx, "web", []ax.ClientSecret{{ID: "key", Hash: hash, ExpiresAt: time.Now().Add(time.Hour)}}))
		web.ID, web.Revision, web.Enabled = "disabled", "", false
		_, err = l.SaveClient(ctx, web)
		check(t, err)
		check(t, l.SetSubjectEnabled(ctx, "disabled", false))
		check(t, linker.Link(ctx, ext, "alice"))
	} else {
		data, err := os.ReadFile("state.json")
		check(t, err)
		check(t, json.Unmarshal(data, &state))
	}

	client, found, err := l.LookupClient(ctx, "web")
	check(t, err)
	if !found || !client.Enabled || client.Revision != state.Revision {
		t.Fatal("registration changed")
	}
	disabled, found, err := l.LookupClient(ctx, "disabled")
	check(t, err)
	if !found || disabled.Enabled {
		t.Fatal("disabled registration lost")
	}
	check(t, l.VerifyClientSecret(ctx, "web", state.Secret))
	user, ok, err := linker.Lookup(ctx, ext)
	check(t, err)
	if !ok || user != "alice" {
		t.Fatal("upstream binding lost")
	}

	key, ok, err := l.ConsentKeyFor(ctx, user, "web", "api")
	check(t, err)
	if !ok {
		t.Fatal("consent key unavailable")
	}
	if phase == "seed" {
		check(t, l.ConsentStore().Save(ctx, key, ax.RememberedConsent{Scopes: []string{"read"}}))
	}
	_, remembered, err := l.ConsentStore().Find(ctx, key)
	check(t, err)
	if remembered != (phase == "seed" || phase == "rollback") {
		t.Fatal("wrong consent partition")
	}

	return state, user
}

type host struct {
	http.Handler
	secret, session string
}

func newHost(t *testing.T, l ax.Ledger, state handoff, user string) *host {
	host := &host{secret: state.Secret, session: "active"}
	h := ax.Dependencies{
		Store: l.Store,
		Browser: ax.Browser{
			Login: ax.CurrentFunc(func(*http.Request) (ax.Identity, error) {
				return ax.Identity{Subject: user, SessionRef: host.session, AuthTime: time.Now()}, nil
			}),
			Status: ax.StatusFunc(func(context.Context, string, string) (bool, error) { return true, nil }),
			Policy: ax.PolicyFunc(func(context.Context, ax.Access) (bool, error) { return true, nil }),
		},
		Tokens: ax.Tokens{
			Refresh:      &ax.RefreshConfig{},
			AllowService: func(context.Context, ax.ServiceIdentity) (bool, error) { return true, nil },
			ResourceAuth: func(_ context.Context, id, secret string) (string, error) {
				if id == "api" && secret == state.Secret {
					return "api", nil
				}
				return "", ax.ErrDenied
			},
		},
		Extensions: ax.Extensions{
			Device: &ax.DeviceConfig{VerificationURI: issuer + "/verify"},
			PAR:    &ax.PARConfig{},
		},
	}
	configure(l, &h)
	op, err := fosite.New(fosite.Config{Issuer: issuer, Audience: "api", Key: state.SigningKey, Secret: state.Protocol}, h)
	check(t, err)
	host.Handler = op
	return host
}

func (h *host) post(t *testing.T, path string, form url.Values, status int, out any) {
	t.Helper()
	r := httptest.NewRequest("POST", issuer+path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	id := "web"
	if path == "/introspect" {
		id = "api"
	}
	r.SetBasicAuth(id, h.secret)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("%s returned %d, want %d", path, w.Code, status)
	}
	if out != nil {
		check(t, json.Unmarshal(w.Body.Bytes(), out))
	}
}

func (h *host) issue(t *testing.T) credentials {
	t.Helper()
	var c credentials
	c.Verifier = oauth2.GenerateVerifier()
	q := url.Values{
		"client_id": {"web"}, "redirect_uri": {callback}, "scope": {"read write"},
		"response_type": {"code"}, "state": {rand.Text()}, "code_challenge_method": {"S256"},
		"code_challenge": {oauth2.S256ChallengeFromVerifier(c.Verifier)},
	}
	authorize := func() string {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", issuer+"/authorize?"+q.Encode(), nil))
		cookies := w.Result().Cookies()
		if w.Code == 303 {
			target, err := w.Result().Location()
			check(t, err)
			r := httptest.NewRequest("GET", issuer+target.RequestURI(), nil)
			for _, c := range cookies {
				r.AddCookie(c)
			}
			w = httptest.NewRecorder()
			h.ServeHTTP(w, r)
		}
		var prompt struct {
			ID, CSRF string
			Scopes   []string
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &prompt) != nil || prompt.ID == "" {
			t.Fatalf("authorize %d", w.Code)
		}
		if strings.Join(prompt.Scopes, " ") != "read write" {
			t.Fatal("unexpected scopes on consent page")
		}
		form := url.Values{"id": {prompt.ID}, "csrf": {prompt.CSRF}}
		// Only the new UI accepts a partial selection.
		if approvedScope == "read" {
			form.Set("decision", "approve")
			form.Set("scope", "read")
		}
		r := httptest.NewRequest("POST", issuer+"/approve", strings.NewReader(form.Encode()))
		r.Header.Set("Origin", issuer)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		w = httptest.NewRecorder()
		h.ServeHTTP(w, r)
		loc, err := w.Result().Location()
		if err != nil || w.Code != 303 || loc.Query().Get("state") != q.Get("state") || loc.Query().Get("code") == "" {
			t.Fatalf("approve %d", w.Code)
		}
		return loc.Query().Get("code")
	}
	h.post(t, "/token", url.Values{"grant_type": {"authorization_code"}, "code": {authorize()}, "code_verifier": {c.Verifier}, "redirect_uri": {callback}}, 200, &c)
	var machine credentials
	h.post(t, "/token", url.Values{"grant_type": {"client_credentials"}, "scope": {"read"}}, 200, &machine)
	c.Machine = machine.Access
	h.post(t, "/device/authorize", url.Values{"scope": {"read"}}, 200, &c)
	h.post(t, "/par", q, 201, &c)
	c.Code = authorize()
	if c.Machine == "" || c.Access == "" || c.Refresh == "" || c.Device == "" || c.PAR == "" {
		t.Fatal("missing credential")
	}
	return c
}

func (h *host) active(t *testing.T, c credentials, want bool) {
	t.Helper()
	for _, token := range []struct{ raw, scope string }{
		{c.Access, approvedScope}, {c.Refresh, approvedScope}, {c.Machine, "read"},
	} {
		var info struct {
			Active *bool
			Scope  string
		}
		h.post(t, "/introspect", url.Values{"token": {token.raw}}, 200, &info)
		if info.Active == nil || *info.Active != want {
			t.Fatalf("unexpected token state, want active=%v", want)
		}
		if want && info.Scope != token.scope {
			t.Fatalf("introspected scope %q, want %q", info.Scope, token.scope)
		}
	}
}

func (h *host) rejectOld(t *testing.T, c credentials) {
	t.Helper()
	h.active(t, c, false)
	for _, form := range []url.Values{
		{"grant_type": {"authorization_code"}, "code": {c.Code}, "code_verifier": {c.Verifier}, "redirect_uri": {callback}},
		{"grant_type": {"refresh_token"}, "refresh_token": {c.Refresh}},
		{"grant_type": {ax.GrantTypeDeviceCode}, "device_code": {c.Device}},
	} {
		var reply struct {
			Error string `json:"error"`
		}
		h.post(t, "/token", form, 400, &reply)
		if reply.Error != "invalid_grant" && reply.Error != "expired_token" {
			t.Fatal("stale credential not rejected as expired or invalid")
		}
	}
	w := httptest.NewRecorder()
	q := url.Values{"client_id": {"web"}, "request_uri": {c.PAR}}
	h.ServeHTTP(w, httptest.NewRequest("GET", issuer+"/authorize?"+q.Encode(), nil))
	if w.Code != 400 || w.Header().Get("Location") != "" {
		t.Fatal("old PAR accepted")
	}
}
func prepareHandoff(t *testing.T, l ax.Ledger, state *handoff) {
	ctx := t.Context()
	// Record both a completed logout and one whose host callback is still due.
	a := ax.Access{Subject: "alice", ClientID: "web", Audience: "api", Scopes: []string{"read"}}
	ok, err := l.ApproveSilent(ctx, "pending-code", "pending", []byte("codec"), a, callback)
	check(t, err)
	if !ok {
		t.Fatal("pending session not registered")
	}
	for _, ref := range []string{"ended", "pending"} {
		check(t, l.BeginLogoutConfirm(ctx, ref, ref, "alice", "browser", "proof", "web", "", "", time.Now()))
		_, err := l.ConfirmLogout(ctx, ref, ref, "browser", "proof", time.Now())
		check(t, err)
	}
	check(t, l.CompleteLogout(ctx, "ended", time.Now()))
	failure := errors.New("delivery interrupted")
	rep, err := l.DeliverLogoutJobs(ctx, 1, func(_ context.Context, j ax.LogoutJob) error {
		state.JobID = j.EventID
		return failure
	})
	check(t, err)
	if rep.Failed != 1 || state.JobID == "" {
		t.Fatal("logout job missing")
	}
	// Lose the queue acknowledgement after the business transaction committed.
	_, err = l.DeliverEvents(ctx, 1, func(ctx context.Context, e ax.Event) error {
		state.EventID = e.ID
		if err := ax.UpdateOnce(ctx, l.Store, e.ID, func(tx ax.Tx) error { return tx.StateTx().Set(ctx, "effect/"+e.ID, []byte("once")) }); err != nil {
			return err
		}
		return failure
	})
	if !errors.Is(err, failure) || state.EventID == "" {
		t.Fatal("event not left pending", err)
	}
}

func verifySessions(t *testing.T, l ax.Ledger, pending bool) {
	ctx := t.Context()
	waiting, err := l.LogoutPending(ctx, "pending")
	check(t, err)
	if waiting != pending {
		t.Fatal("pending state differs")
	}
	for _, ref := range []string{"ended", "pending", "disabled", "active"} {
		if ref == "active" && pending {
			continue
		}
		sub := "alice"
		if ref == "disabled" {
			sub = ref
		}
		a := ax.Access{Subject: sub, ClientID: "web", Audience: "api", Scopes: []string{"read"}}
		ok, err := l.ApproveSilent(ctx, "deny-"+ref, ref, []byte("codec"), a, callback)
		check(t, err)
		if ok {
			t.Fatal("accepted ended session or disabled subject", ref)
		}
	}
}

func resumeLogout(t *testing.T, l ax.Ledger, session, jobID string) {
	ctx := t.Context()
	calls := 0
	for range 2 {
		_, err := l.RetryLogouts(ctx, 10, func(_ context.Context, ref string) error {
			if ref != session {
				return errors.New("wrong host session")
			}
			calls++
			return nil
		})
		check(t, err)
	}
	if calls != 1 {
		t.Fatal("wrong number of session terminations", calls)
	}
	rep, err := l.DeliverLogoutJobs(ctx, 10, func(_ context.Context, j ax.LogoutJob) error {
		if j.EventID == "" || (jobID != "" && j.EventID != jobID) || j.SessionRef != session || j.Subject != "alice" || j.ClientID != "web" {
			return errors.New("job identity changed")
		}
		return nil
	})
	check(t, err)
	if rep.Delivered != 1 || rep.Failed != 0 {
		t.Fatal("logout job not handed off")
	}
}

func resumeWork(t *testing.T, l ax.Ledger, state handoff) {
	ctx := t.Context()
	resumeLogout(t, l, "pending", state.JobID)
	n, err := l.DeliverEvents(ctx, 1, func(ctx context.Context, e ax.Event) error {
		if e.ID != state.EventID || e.Issuer != issuer {
			return errors.New("event identity changed")
		}
		return ax.UpdateOnce(ctx, l.Store, e.ID, func(ax.Tx) error { return errors.New("duplicate business effect") })
	})
	check(t, err)
	if n != 1 {
		t.Fatal("expected one redelivery")
	}
}

// RC.1 can emit two different IDs for the same administrative logout.
// The old consumer also deduplicates that operation by its immutable session.
func verifyCompletion(t *testing.T, l ax.Ledger) {
	ctx := t.Context()
	events := 0
	_, err := l.DeliverEvents(ctx, 100, func(ctx context.Context, e ax.Event) error {
		if e.Kind != ax.EventSessionEnded || e.Reference != "active" {
			return nil
		}
		events++
		return ax.UpdateOnce(ctx, l.Store, "finish/"+e.Reference, func(tx ax.Tx) error {
			if _, err := tx.State().Get(ctx, "effect/finish"); !errors.Is(err, ax.ErrNotFound) {
				return errors.New("duplicate logout effect")
			}
			return tx.StateTx().Set(ctx, "effect/finish", []byte("once"))
		})
	})
	check(t, err)
	if events != 1 {
		t.Fatalf("unexpected logout completions: %d", events)
	}
	check(t, update(ctx, l.Store, func(tx ax.Tx) error {
		if v, err := tx.State().Get(ctx, "effect/finish"); err != nil || string(v) != "once" {
			return errors.New("missing logout effect")
		}
		return nil
	}))
	t.Logf("administrative logout: events=%d effects=1", events)
}
