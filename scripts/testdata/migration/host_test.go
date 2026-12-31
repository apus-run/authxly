package consumer

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	galadb "github.com/apus-run/gala/components/db"
	"golang.org/x/oauth2"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/contrib/fosite"
	"github.com/apus-run/authxly/contrib/oidcclient"
	db "github.com/apus-run/authxly/storage/db"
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
	s, err := db.New(p)
	check(t, err)
	if phase == "init" {
		check(t, s.Migrate(ctx))
		return
	}
	admin, err := ax.NewAdmin(issuer, s)
	check(t, err)
	l := localState{admin, s}
	// Only exercise these on disposable copies of the frozen new partition.
	if phase == "deferred" || phase == "dead" {
		check(t, ax.Ready(ctx, s, "new-frozen"))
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
	state, user := loadState(t, l, phase)
	h := newHost(t, l, state, user)
	switch phase {
	case "trial08", "trial09":
		check(t, ax.Ready(ctx, s, "frozen"))
		h.active(t, state.Old, true)
		if phase == "trial09" {
			return
		}
		verifySessions(t, l, state)
		return
	case "trial":
		h.rejectOld(t, state.Old)
		verifySessions(t, l, state)
		return
	case "live", "live08", "live09":
		if phase == "live08" || phase == "live09" {
			check(t, ax.Checkpoint(ctx, s, "retired", "live"))
			h.active(t, state.Old, true)
		} else {
			check(t, ax.Checkpoint(ctx, s, "", "live"))
			h.rejectOld(t, state.Old)
		}
		if phase != "live09" {
			verifySessions(t, l, state)
			resumeLogout(t, l, "pending", state.JobID)
		}
		resumeEvent(t, l, state)
		state.New = h.issue(t)
		h.active(t, state.New, true)
		check(t, l.RevokeSession(ctx, ax.SessionRef(h.session)))
		pending, err := l.LogoutPending(ctx, ax.SessionRef(h.session))
		check(t, err)
		if !pending {
			t.Fatal("administrative logout missing before handoff")
		}
		check(t, update(ctx, s, func(tx ax.Tx) error { return tx.StateTx().Set(ctx, "effect/cutover", []byte("accepted")) }))
		if phase == "live08" || phase == "live09" {
			check(t, l.RevokeClientGrants(ctx, "web"))
			h.active(t, state.Old, false)
			h.active(t, state.New, false)
		}
		check(t, ax.Checkpoint(ctx, s, "live", "new-frozen"))
	default:
		t.Fatal("unexpected phase")
	}
	data, err := json.Marshal(state)
	check(t, err)
	check(t, os.WriteFile("state.json", data, 0600))
}

type localState struct {
	*ax.Admin
	Store ax.Store
}

func loadState(t *testing.T, l localState, phase string) (handoff, string) {
	ctx := t.Context()
	var state handoff
	linker := oidcclient.StoreLinker{Store: l.Store}
	ext := oidcclient.ExternalIdentity{Issuer: "https://upstream.example", Subject: "account"}
	data, err := os.ReadFile("state.json")
	check(t, err)
	check(t, json.Unmarshal(data, &state))

	client, err := l.Client(ctx, "web")
	check(t, err)
	if !client.Enabled || client.Revision != state.Revision {
		t.Fatal("registration changed")
	}
	disabled, err := l.Client(ctx, "disabled")
	check(t, err)
	if disabled.Enabled {
		t.Fatal("disabled registration lost")
	}
	check(t, l.Clients().VerifySecret(ctx, "web", state.Secret))
	user, ok, err := linker.Lookup(ctx, ext)
	check(t, err)
	if !ok || user != "alice" {
		t.Fatal("upstream binding lost")
	}

	key := ax.ConsentKey{Subject: ax.SubjectID(user), ClientID: "web", Audience: "api", ClientRevision: client.Revision}
	_, remembered, err := l.Consents().Find(ctx, key)
	check(t, err)
	if remembered != (phase == "trial08" || phase == "live08" || phase == "trial09" || phase == "live09") {
		t.Fatal("wrong consent partition")
	}

	return state, user
}

type host struct {
	http.Handler
	secret, session string
}

func newHost(t *testing.T, l localState, state handoff, user string) *host {
	host := &host{secret: state.Secret, session: "active"}
	keys, err := ax.NewRSAKeySet(state.SigningKey)
	check(t, err)
	a, err := ax.New(ax.Config{
		Issuer: issuer, Audience: "api", Store: l.Store, Keys: keys,
		Status: ax.StatusFunc(func(context.Context, ax.SessionRef, ax.SubjectID) (bool, error) { return true, nil }),
		Policy: ax.PolicyFunc(func(context.Context, ax.Access) (bool, error) { return true, nil }),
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
	})
	check(t, err)
	b := ax.Browser{Login: ax.CurrentFunc(func(*http.Request) (ax.Identity, error) {
		return ax.Identity{Subject: ax.SubjectID(user), SessionRef: ax.SessionRef(host.session), AuthTime: time.Now()}, nil
	})}
	configure(&b)
	op, err := fosite.New(a, fosite.Config{Browser: b, Secret: state.Protocol, Device: &ax.DeviceConfig{VerificationURI: issuer + "/verify"}, PAR: &ax.PARConfig{}})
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

// Verify blocked sessions through the public authorization endpoint.
func verifySessions(t *testing.T, l localState, state handoff) {
	waiting, err := l.LogoutPending(t.Context(), "pending")
	check(t, err)
	if !waiting {
		t.Fatal("pending state lost")
	}
	for _, ref := range []string{"ended", "pending", "disabled"} {
		sub := "alice"
		if ref == "disabled" {
			sub = ref
		}
		h := newHost(t, l, state, sub)
		h.session = ref
		q := url.Values{"client_id": {"web"}, "redirect_uri": {callback}, "scope": {"read"}, "response_type": {"code"}, "state": {rand.Text()}, "code_challenge_method": {"S256"}, "code_challenge": {oauth2.S256ChallengeFromVerifier(oauth2.GenerateVerifier())}}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", issuer+"/authorize?"+q.Encode(), nil))
		loc, err := w.Result().Location()
		if err != nil || loc.Query().Get("error") != "access_denied" || loc.Query().Get("state") != q.Get("state") {
			t.Fatalf("unblocked %s: %d", ref, w.Code)
		}
	}
}

func resumeLogout(t *testing.T, l localState, session, jobID string) {
	ctx := t.Context()
	calls := 0
	for range 2 {
		err := l.RetryLogout(ctx, ax.SessionRef(session), func(_ context.Context, ref ax.SessionRef) error {
			if string(ref) != session {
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
		if j.EventID == "" || (jobID != "" && j.EventID != jobID) || string(j.SessionRef) != session || j.Subject != "alice" || j.ClientID != "web" {
			return errors.New("job identity changed")
		}
		return nil
	})
	check(t, err)
	if rep.Delivered != 1 || rep.Failed != 0 {
		t.Fatal("logout job not handed off")
	}
}

func resumeEvent(t *testing.T, l localState, state handoff) {
	ctx := t.Context()
	n, err := l.Outbox().DeliverOrdered(ctx, 1, func(ctx context.Context, e ax.Event) error {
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
