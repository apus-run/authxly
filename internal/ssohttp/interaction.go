package ssohttp

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/browser"
	"github.com/apus-run/authxly/internal/check"
	"github.com/apus-run/authxly/internal/endpoints"
	"github.com/apus-run/authxly/internal/interaction"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/internal/protocol"
)

var (
	ErrLoginRequired   = interaction.ErrLoginRequired
	ErrConsentRequired = interaction.ErrConsentRequired
)

type Approval = interaction.Approval

// Flow binds HTTP requests to the protocol interaction service.
type Flow struct {
	Host      protocol.Host
	Audience  string
	Issuer    func(context.Context) string
	IssueCode func(context.Context, Approval) (string, error)
	// A native OP completes approval on a separate callback.
	Callback func(context.Context, string) string
	path     string
}

func (f *Flow) core(ctx context.Context) *interaction.Flow {
	b := f.Host.Browser
	return &interaction.Flow{
		Service:  interaction.NewService(f.ledger(ctx), f.Audience, b.Policy, b.Status, b.Consents, f.Host.Tokens.Refresh),
		Action:   action(f.Issuer(ctx), f.path),
		Consents: b.Consents, ConsentTTL: f.Host.ConsentDuration(),
		Notify:    f.Host.NotifyGrantIssued,
		IssueCode: f.IssueCode, Callback: f.Callback,
	}
}
func (f *Flow) Mount(mux *endpoints.Router, wrap func(http.Handler) http.Handler) error {
	if f.Host.Browser.UI == nil {
		return errors.New("authxly: missing UI")
	}
	p, h := f.Host.Browser.UI(f)
	f.path = p
	if !strings.HasPrefix(p, "/") || check.Nil(h) {
		return ax.ErrInvalid
	}
	resume := http.Handler(http.HandlerFunc(f.resume))
	if wrap != nil {
		resume = wrap(resume)
	}
	mux.Handle(ax.EndpointResume, interaction.ResumePath, resume)
	if wrap != nil {
		h = wrap(h)
	}
	mux.HandleFunc(ax.EndpointInteraction, p, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		h.ServeHTTP(w, r)
	})
	return nil
}

func (f *Flow) ledger(ctx context.Context) ledger.Ledger {
	return ledger.Ledger{Issuer: f.Issuer(ctx), Store: f.Host.Store, Registry: f.Host.Registry()}
}

func (f *Flow) proof(ctx context.Context, cookie string) string {
	return interaction.Proof(f.Issuer(ctx), f.Audience, cookie)
}
func csrf(id, proof string) string { return Digest("csrf:" + id + ":" + proof) }

type boundRequest struct {
	*http.Request
	id, proof string
	flow      *Flow
}

// Resolve only from the stored interaction. A browser form cannot select
// a new resource. The mounted handler is shared by concurrent requests.
func (f Flow) restore(ctx context.Context, id, verifier string) (*Flow, error) {
	if len(f.Host.Resources) > 0 && f.Callback == nil {
		core := f.core(ctx)
		core.Resources = f.Host.Resources
		target, err := core.StoredAudience(ctx, id, verifier)
		if err != nil {
			return nil, err
		}
		f.Audience = target
	}
	return &f, nil
}

func (f *Flow) bound(b ax.Binding, method string) (boundRequest, error) {
	r, id, token := browser.Request(browser.Binding(b))
	if r == nil || id == "" || r.Method != method || f.Issuer(r.Context()) == "" {
		return boundRequest{}, ax.ErrDenied
	}
	cookie, ok := ReadBrowserCookie(r)
	if !ok {
		return boundRequest{}, ax.ErrDenied
	}
	ctx := r.Context()
	selected, err := f.restore(ctx, id, "")
	if err != nil {
		return boundRequest{}, err
	}
	proof := selected.proof(ctx, cookie)
	if method == "POST" && (!sameOrigin(r, f.Issuer(ctx)) || subtle.ConstantTimeCompare([]byte(token), []byte(csrf(id, proof))) != 1) {
		return boundRequest{}, ax.ErrDenied
	}
	return boundRequest{r, id, proof, selected}, ctx.Err()
}

func (f *Flow) current(r *http.Request) (ax.Identity, error) {
	i, err := f.Host.Browser.Login.Current(r)
	if err != nil {
		if errors.Is(err, http.ErrNoCookie) && !errors.Is(err, ax.ErrCommitUnknown) {
			return ax.Identity{}, ax.ErrDenied
		}
		return ax.Identity{}, err
	}
	if !i.SatisfiesAuth("", false, nil, time.Now()) {
		return ax.Identity{}, ax.ErrDenied
	}
	return i, nil
}

func (f *Flow) Start(w http.ResponseWriter, r *http.Request, cl ax.Client, q url.Values, at time.Time) (string, string, error) {
	ctx := r.Context()
	proof := f.proof(ctx, EnsureBrowserCookie(w, r))
	i, err := f.current(r)
	if err != nil && !ax.IsDenied(err) {
		return "", "", err
	}
	return f.core(ctx).Start(ctx, cl, q, at, proof, i)
}

func (f *Flow) Get(b ax.Binding) (ax.FormPrompt, error) {
	r, err := f.bound(b, "GET")
	if err != nil {
		return ax.FormPrompt{}, err
	}
	ctx := r.Context()
	flow := r.flow.core(ctx)
	p, err := flow.Form(ctx, r.id, r.proof, func() (ax.Identity, error) { return f.current(r.Request) })
	if err != nil {
		return ax.FormPrompt{}, err
	}
	return ax.FormPrompt{Prompt: p, Action: flow.Action, CSRF: csrf(r.id, r.proof)}, nil
}

func (f *Flow) submit(b ax.Binding, fn func(*interaction.Flow, context.Context, string, string, ax.Identity) (string, error)) (ax.Redirect, error) {
	r, err := f.bound(b, "POST")
	if err != nil {
		return ax.Redirect{}, err
	}
	who, err := f.current(r.Request)
	if err != nil {
		return ax.Redirect{}, err
	}
	dest, err := fn(r.flow.core(r.Context()), r.Context(), r.id, r.proof, who)
	if err != nil {
		return ax.Redirect{}, err
	}
	return ax.Redirect(browser.To(dest)), nil
}
func (f *Flow) Resume(b ax.Binding) (ax.Redirect, error) {
	return f.submit(b, (*interaction.Flow).Login)
}
func (f *Flow) Deny(b ax.Binding) (ax.Redirect, error) {
	return f.submit(b, (*interaction.Flow).Refuse)
}
func (f *Flow) Approve(b ax.Binding, d ax.GrantDecision) (ax.Redirect, error) {
	return f.submit(b, func(core *interaction.Flow, ctx context.Context, id, proof string, i ax.Identity) (string, error) {
		return core.Accept(ctx, id, proof, i, d)
	})
}
func (f Flow) Issued(ctx context.Context, code string, a Approval) {
	f.Audience = a.Access.Audience
	f.core(ctx).Issued(ctx, code, a)
}

func (f *Flow) browserIdentity(r *http.Request) (string, ax.Identity, error) {
	cookie, ok := ReadBrowserCookie(r)
	if !ok {
		return "", ax.Identity{}, ax.ErrDenied
	}
	i, err := f.current(r)
	return f.proof(r.Context(), cookie), i, err
}

func (f *Flow) resume(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	q, err := url.ParseQuery(r.URL.RawQuery)
	if r.Method != "GET" || err != nil || len(q) != 2 || len(q["verifier"]) != 1 || len(q["id"]) != 1 {
		w.WriteHeader(403)
		return
	}
	dest, err := f.resumeDecision(r, q.Get("id"), q.Get("verifier"))
	if err == nil {
		browser.To(dest).ServeHTTP(w, r)
		return
	}
	if ax.IsDenied(err) {
		w.WriteHeader(403)
	} else {
		w.WriteHeader(503)
	}
}

func (f *Flow) resumeDecision(r *http.Request, id, verifier string) (string, error) {
	selected, err := f.restore(r.Context(), id, verifier)
	if err != nil {
		return "", err
	}
	proof, who, err := selected.browserIdentity(r)
	if err != nil {
		return "", err
	}
	return selected.core(r.Context()).Resume(r.Context(), id, verifier, proof, who)
}

func (f *Flow) Confirmed(r *http.Request, id string) (Approval, error) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q["verifier"]) != 1 {
		return Approval{}, ax.ErrDenied
	}
	proof, i, err := f.browserIdentity(r)
	if err != nil {
		return Approval{}, err
	}
	return f.core(r.Context()).Confirmed(r.Context(), id, q.Get("verifier"), proof, i)
}

func (f *Flow) Engine(ctx context.Context) protocol.Engine { return f.ledger(ctx) }
