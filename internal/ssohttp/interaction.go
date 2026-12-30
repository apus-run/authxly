package ssohttp

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/browser"
	"github.com/apus-run/authxly/internal/check"
	"github.com/apus-run/authxly/internal/endpoints"
)

var (
	ErrLoginRequired   = errors.New("login_required")
	ErrConsentRequired = errors.New("consent_required")
)

// Flow owns the common browser state machine. Only code issuance differs.
type Flow struct {
	Host      ax.Dependencies
	Audience  string
	Issuer    func(context.Context) string
	IssueCode func(context.Context, Approval) (string, error)
	// A native OP completes approval on a separate callback.
	Callback func(context.Context, string) string
	path     string
}

type Approval struct {
	ID               string
	Query            url.Values
	Client           ax.Client
	Identity         ax.Identity
	Access           ax.Access
	At               time.Time
	Remember         bool
	LoginID, Browser string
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

func (f *Flow) Ledger(ctx context.Context) ax.Ledger {
	return ax.Ledger{Issuer: f.Issuer(ctx), Store: f.Host.Store, Registry: f.Host.ClientRegistry}
}

func (f *Flow) proof(ctx context.Context, cookie string) string {
	return Digest(f.Issuer(ctx) + "\x00" + f.Audience + "\x00" + cookie)
}

func consentProof(proof, subject string) string { return Digest(proof + ":" + subject) }

func csrf(id, proof string) string { return Digest("csrf:" + id + ":" + proof) }

type boundRequest struct {
	*http.Request
	id, proof string
}

func (f *Flow) bound(b ax.Binding, method string) (boundRequest, error) {
	r, id, token := browser.Request(b)
	if r == nil || id == "" || r.Method != method || f.Issuer(r.Context()) == "" {
		return boundRequest{}, ax.ErrDenied
	}
	cookie, ok := ReadBrowserCookie(r)
	if !ok {
		return boundRequest{}, ax.ErrDenied
	}
	ctx := r.Context()
	proof := f.proof(ctx, cookie)
	if method == "POST" && (!sameOrigin(r, f.Issuer(ctx)) || subtle.ConstantTimeCompare([]byte(token), []byte(csrf(id, proof))) != 1) {
		return boundRequest{}, ax.ErrDenied
	}
	return boundRequest{r, id, proof}, ctx.Err()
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

// Start receives a validated registration, redirect URI and protocol parameters.
func (f *Flow) Start(w http.ResponseWriter, r *http.Request, cl ax.Client, q url.Values, at time.Time) (string, string, error) {
	ctx := r.Context()
	force, _, none, err := ParsePrompt(q.Get("prompt"))
	if err != nil {
		return "", "", ax.ErrInvalid
	}
	age, err := ParseMaxAge(q.Get("max_age"))
	if err != nil {
		return "", "", ax.ErrInvalid
	}
	proof := f.proof(ctx, EnsureBrowserCookie(w, r))
	i, err := f.current(r)
	if err != nil && !ax.IsDenied(err) {
		return "", "", err
	}
	if !i.SatisfiesAuth("", force, age, time.Now()) {
		if none {
			return "", "", ErrLoginRequired
		}
		id := RandomToken()
		force = force || age != nil && *age == 0
		if err := f.Ledger(ctx).BeginLogin(ctx, Digest(id), proof, cl, q.Encode(), force, age, at); err != nil {
			return "", "", err
		}
		return id, action(f.Issuer(ctx), f.path) + "?id=" + id, nil
	}
	return f.offer(ctx, cl, q, at, i, "", proof)
}

func (f *Flow) offer(ctx context.Context, cl ax.Client, q url.Values, at time.Time, i ax.Identity, login, proof string) (string, string, error) {
	db := f.Ledger(ctx)
	scopes := strings.Split(q.Get("scope"), " ")
	a := ax.Access{Subject: i.Subject, ClientID: cl.ID, ClientRevision: cl.Revision, Audience: f.Audience, Scopes: scopes}
	d, err := ax.Decide(ctx, ax.WithSession(f.Host.Browser.Policy, f.Host.Browser.Status, i.SessionRef), a)
	if err != nil {
		return "", "", err
	}
	if slices.Contains(scopes, "openid") && !slices.Contains(d.Scopes, "openid") {
		return "", "", ax.ErrDenied
	}
	a.Scopes = d.Scopes
	q.Set("scope", strings.Join(a.Scopes, " "))
	_, forceConsent, none, _ := ParsePrompt(q.Get("prompt"))
	silent := false
	if !forceConsent && f.Host.Browser.Consents != nil && !slices.Contains(a.Scopes, "offline_access") {
		_, prev, err := f.rememberedConsent(ctx, i.Subject, cl)
		if err != nil {
			return "", "", err
		}
		silent = prev.Covers(a.Scopes, time.Now())
	}
	if none && !silent {
		return "", "", ErrConsentRequired
	}
	approval := Approval{Query: q, Access: a, Client: cl, Identity: i, At: at}
	if silent {
		if err := f.Host.Bound(ctx, i.SessionRef, a); err != nil {
			return "", "", err
		}
		if f.Callback == nil {
			approval.LoginID, approval.Browser = login, proof
			dest, err := f.IssueCode(ctx, approval)
			return "", dest, err
		}
	}
	id := RandomToken()
	key := Digest(id)
	if login != "" {
		err = db.CompleteLogin(ctx, login, proof, key, i.SessionRef, consentProof(proof, i.Subject), q.Encode(), at, a, q.Get("redirect_uri"))
	} else {
		err = db.BeginAccess(ctx, key, i.SessionRef, consentProof(proof, i.Subject), q.Encode(), at, a, q.Get("redirect_uri"))
	}
	if err != nil {
		return "", "", err
	}
	if silent {
		approval.ID = id
		dest, err := f.issue(ctx, approval)
		return id, dest, err
	}
	return id, action(f.Issuer(ctx), f.path) + "?id=" + id, nil
}

func (f *Flow) Get(b ax.Binding) (ax.Prompt, error) {
	r, err := f.bound(b, "GET")
	if err != nil {
		return ax.Prompt{}, err
	}
	ctx := r.Context()
	st, found, err := f.Ledger(ctx).PeekLogin(ctx, Digest(r.id), r.proof)
	if err != nil {
		return ax.Prompt{}, err
	}
	p := ax.Prompt{Action: action(f.Issuer(ctx), f.path), ID: r.id, CSRF: csrf(r.id, r.proof)}
	if found {
		p.Kind = ax.PromptLogin
		if st.Force || st.MaxAge != nil {
			p.Kind = ax.PromptReauthenticate
		}
		p.ClientID, p.Force, p.MaxAge = st.ClientID, st.Force, st.MaxAge
		return p, nil
	}
	if f.Callback != nil {
		if _, err := confirmationData(ctx, f.Host.Store, Digest(r.id)); err == nil {
			return ax.Prompt{}, ax.ErrDenied
		} else if !errors.Is(err, ax.ErrNotFound) {
			return ax.Prompt{}, err
		}
	}
	a, err := f.pending(r)
	if err != nil {
		return ax.Prompt{}, err
	}
	p.Kind, p.ClientID, p.Subject, p.Scopes = ax.PromptConsent, a.Client.ID, a.Identity.Subject, a.Access.Scopes
	return p, nil
}

func (f *Flow) Resume(b ax.Binding) (ax.Redirect, error) {
	r, err := f.bound(b, "POST")
	if err != nil {
		return ax.Redirect{}, err
	}
	ctx := r.Context()
	key := Digest(r.id)
	st, found, err := f.Ledger(ctx).PeekLogin(ctx, key, r.proof)
	if err != nil {
		return ax.Redirect{}, err
	}
	if !found {
		return ax.Redirect{}, ax.ErrDenied
	}
	i, err := f.current(r.Request)
	if err != nil {
		return ax.Redirect{}, err
	}
	if !i.SatisfiesAuth(r.id, st.Force, st.MaxAge, time.Now()) {
		return ax.Redirect{}, ax.ErrDenied
	}
	q, err := url.ParseQuery(st.Query)
	if err != nil || q.Get("client_id") != st.ClientID {
		return ax.Redirect{}, ax.ErrDenied
	}
	cl, err := f.client(ctx, q)
	if err != nil {
		return ax.Redirect{}, err
	}
	if cl.Revision != st.ClientRevision {
		return ax.Redirect{}, ax.ErrDenied
	}
	_, dest, err := f.offer(ctx, cl, q, st.At, i, key, r.proof)
	if err != nil {
		return ax.Redirect{}, err
	}
	return browser.To(dest), nil
}

func (f *Flow) client(ctx context.Context, q url.Values) (ax.Client, error) {
	cl, ok, err := f.Host.ResolveClient(ctx, q.Get("client_id"))
	if err != nil {
		return ax.Client{}, err
	}
	if !ok || !cl.MatchesRedirect(q.Get("redirect_uri")) || !cl.Allows(ax.GrantTypeAuthorizationCode, f.Audience, strings.Split(q.Get("scope"), " ")) {
		return ax.Client{}, ax.ErrDenied
	}
	return cl, nil
}

func (f *Flow) pending(r boundRequest) (Approval, error) {
	ctx := r.Context()
	i, err := f.current(r.Request)
	if err != nil {
		return Approval{}, err
	}
	key := Digest(r.id)
	raw, at, err := f.Ledger(ctx).Pending(ctx, key, i.SessionRef, consentProof(r.proof, i.Subject))
	if err != nil {
		return Approval{}, err
	}
	q, err := url.ParseQuery(raw)
	if err != nil || raw == "" {
		return Approval{}, ax.ErrDenied
	}
	cl, err := f.client(ctx, q)
	if err != nil {
		return Approval{}, err
	}
	a := ax.Access{ClientID: cl.ID, ClientRevision: cl.Revision, Audience: f.Audience, Subject: i.Subject, Scopes: strings.Split(q.Get("scope"), " ")}
	if err := f.Host.Bound(ctx, i.SessionRef, a); err != nil {
		return Approval{}, err
	}
	return Approval{ID: r.id, Query: q, At: at, Client: cl, Identity: i, Access: a}, nil
}

func (f *Flow) selectScopes(ctx context.Context, a *Approval, d ax.GrantDecision) error {
	if !d.ValidFor(a.Access.Scopes) || d.Offline && f.Host.Tokens.Refresh == nil || d.Remember && f.Host.Browser.Consents == nil {
		return ax.ErrDenied
	}
	a.Remember = d.Remember
	if slices.Equal(d.Scopes, a.Access.Scopes) {
		return nil
	}
	a.Access.Scopes = slices.Clone(d.Scopes)
	return f.Host.Bound(ctx, a.Identity.SessionRef, a.Access)
}

func (f *Flow) Approve(b ax.Binding, d ax.GrantDecision) (ax.Redirect, error) {
	r, err := f.bound(b, "POST")
	if err != nil {
		return ax.Redirect{}, err
	}
	ctx := r.Context()
	a, err := f.pending(r)
	if err != nil {
		return ax.Redirect{}, err
	}
	if err := f.selectScopes(ctx, &a, d); err != nil {
		return ax.Redirect{}, err
	}
	dest, err := f.issue(ctx, a)
	if err != nil {
		return ax.Redirect{}, err
	}
	return browser.To(dest), nil
}

func (f *Flow) Deny(b ax.Binding) (ax.Redirect, error) {
	r, err := f.bound(b, "POST")
	if err != nil {
		return ax.Redirect{}, err
	}
	ctx := r.Context()
	a, err := f.pending(r)
	if err != nil {
		return ax.Redirect{}, err
	}
	dest, err := f.Ledger(ctx).Deny(ctx, Digest(r.id), a.Identity.SessionRef, consentProof(r.proof, a.Identity.Subject), a.Query.Get("redirect_uri"), a.Query.Get("state"))
	if err != nil {
		return ax.Redirect{}, err
	}
	return browser.To(dest), nil
}

// Native public clients always require interactive consent. Both lookup and
// saving must refer to the same registration that was shown to the user.
func (f *Flow) rememberedConsent(ctx context.Context, subject string, client ax.Client) (ax.ConsentKey, ax.RememberedConsent, error) {
	if client.Public && slices.ContainsFunc(client.RedirectURIs, func(u string) bool { return !strings.HasPrefix(u, "https://") }) {
		return ax.ConsentKey{}, ax.RememberedConsent{}, nil
	}
	key, ok, err := f.Ledger(ctx).ConsentKeyFor(ctx, subject, client.ID, f.Audience)
	if err != nil || !ok || key.ClientRevision != client.Revision {
		return ax.ConsentKey{}, ax.RememberedConsent{}, err
	}
	rc, found, err := f.Host.Browser.Consents.Find(ctx, key)
	if !found {
		rc = ax.RememberedConsent{}
	}
	return key, rc, err
}

func (f *Flow) saveRememberedConsent(ctx context.Context, subject string, client ax.Client, approved []string) {
	key, prev, err := f.rememberedConsent(ctx, subject, client)
	if err != nil || key.ClientID == "" {
		return
	}
	now := time.Now()
	merged := slices.Clone(approved)
	if prev.ExpiresAt.IsZero() || now.Before(prev.ExpiresAt) {
		for _, sc := range prev.Scopes {
			if !slices.Contains(merged, sc) {
				merged = append(merged, sc)
			}
		}
	}
	_ = f.Host.Browser.Consents.Save(ctx, key, ax.RememberedConsent{
		Scopes:    merged,
		ExpiresAt: now.Add(f.Host.ConsentDuration()),
	})
}

func (f *Flow) Issued(ctx context.Context, code string, a Approval) {
	if a.Remember && f.Host.Browser.Consents != nil {
		f.saveRememberedConsent(ctx, a.Identity.Subject, a.Client, a.Access.Scopes)
	}
	f.Host.NotifyGrantIssued(ctx, code, a.Access)
}

// Native OP callbacks run after the consent POST. This marker is not a code.
// The ledger still consumes the pending interaction atomically at SaveAuthCode.
func (f *Flow) issue(ctx context.Context, a Approval) (string, error) {
	if f.Callback == nil {
		return f.IssueCode(ctx, a)
	}
	key := Digest(a.ID)
	decision := ax.GrantDecision{Scopes: a.Access.Scopes, Remember: a.Remember, Offline: slices.Contains(a.Access.Scopes, "offline_access")}
	err := f.Host.Store.Update(ctx, func(t ax.Tx) error {
		i, err := t.Interaction(ctx, ax.InteractionID(key))
		if errors.Is(err, ax.ErrNotFound) {
			return ax.ErrDenied
		}
		if err != nil {
			return err
		}
		if i.Consent == nil || i.Consent.Confirmation != nil || !time.Now().Before(i.ExpiresAt) || i.Consent.Grant.SessionRef != ax.SessionRef(a.Identity.SessionRef) {
			return ax.ErrDenied
		}
		i.Consent.Confirmation = &ax.Confirmation{SessionRef: i.Consent.Grant.SessionRef, Decision: decision}
		return t.PutInteraction(ctx, i)
	})
	if err != nil {
		return "", err
	}
	return f.Callback(ctx, a.ID), nil
}

func (f *Flow) Confirmed(r *http.Request, id string) (Approval, error) {
	ctx := r.Context()
	cookie, ok := ReadBrowserCookie(r)
	if !ok || id == "" {
		return Approval{}, ax.ErrDenied
	}
	m, err := confirmationData(ctx, f.Host.Store, Digest(id))
	if err != nil {
		if errors.Is(err, ax.ErrNotFound) {
			return Approval{}, ax.ErrDenied
		}
		return Approval{}, err
	}
	a, err := f.pending(boundRequest{r, id, f.proof(ctx, cookie)})
	if err != nil {
		return Approval{}, err
	}
	if string(m.SessionRef) != a.Identity.SessionRef {
		return Approval{}, ax.ErrDenied
	}
	if err := f.selectScopes(ctx, &a, m.Decision); err != nil {
		return Approval{}, err
	}
	return a, nil
}

func confirmationData(ctx context.Context, s ax.Store, id string) (*ax.Confirmation, error) {
	var data *ax.Confirmation
	err := s.View(ctx, func(r ax.Reader) error {
		i, err := r.Interaction(ctx, ax.InteractionID(id))
		if err != nil {
			return err
		}
		if i.Consent != nil {
			data = i.Consent.Confirmation
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if data == nil {
		return nil, ax.ErrNotFound
	}
	return data, nil
}
