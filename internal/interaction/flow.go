package interaction

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/model"
	"github.com/apus-run/authxly/store"
)

var (
	ErrLoginRequired   = errors.New("login_required")
	ErrConsentRequired = errors.New("consent_required")
)

// Flow adds provider hooks to the same service used by trusted host decisions.
type Flow struct {
	Service
	Action     string
	Consents   model.ConsentStore
	ConsentTTL time.Duration
	Notify     func(context.Context, model.GrantID, model.Access)
	IssueCode  func(context.Context, Approval) (string, error)
	Callback   func(context.Context, string) string
}

func Proof(issuer, audience, cookie string) string {
	return Digest(issuer + "\x00" + audience + "\x00" + cookie)
}
func ConsentProof(proof, subject string) string { return Digest(proof + ":" + subject) }

type Approval struct {
	ID               string
	Query            url.Values
	Client           model.Client
	Identity         model.Identity
	Access           model.Access
	At               time.Time
	Remember         bool
	LoginID, Browser string
}

func (f *Flow) Start(ctx context.Context, cl model.Client, q url.Values, at time.Time, proof string, i model.Identity) (string, string, error) {
	force, _, none, err := ParsePrompt(q.Get("prompt"))
	if err != nil {
		return "", "", model.ErrInvalid
	}
	age, err := ParseMaxAge(q.Get("max_age"))
	if err != nil {
		return "", "", model.ErrInvalid
	}
	if !i.SatisfiesAuth("", force, age, time.Now()) {
		if none {
			return "", "", ErrLoginRequired
		}
		id := RandomToken()
		force = force || age != nil && *age == 0
		if err := f.DB.BeginLogin(ctx, Digest(id), proof, cl, f.Audience, q.Encode(), force, age, at); err != nil {
			return "", "", err
		}
		return id, f.Action + "?id=" + id, nil
	}
	return f.offer(ctx, cl, q, at, i, "", proof)
}

func (f *Flow) offer(ctx context.Context, cl model.Client, q url.Values, at time.Time, i model.Identity, login, proof string) (string, string, error) {
	db := f.DB
	scopes := strings.Split(q.Get("scope"), " ")
	a := model.Access{Subject: i.Subject, ClientID: cl.ID, ClientRevision: cl.Revision, Audience: f.Audience, Scopes: scopes}
	d, err := model.Decide(ctx, model.WithSession(f.Policy, f.Status, i.SessionRef), a)
	if err != nil {
		return "", "", err
	}
	if slices.Contains(scopes, "openid") && !slices.Contains(d.Scopes, "openid") {
		return "", "", model.ErrDenied
	}
	a.Scopes = d.Scopes
	q.Set("scope", strings.Join(a.Scopes, " "))
	_, forceConsent, none, _ := ParsePrompt(q.Get("prompt"))
	silent := false
	if !forceConsent && f.Consents != nil && !slices.Contains(a.Scopes, "offline_access") {
		_, prev, err := f.rememberedConsent(ctx, string(i.Subject), cl)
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
		if err := f.bound(ctx, string(i.SessionRef), a); err != nil {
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
		err = db.CompleteLogin(ctx, login, proof, key, string(i.SessionRef), ConsentProof(proof, string(i.Subject)), q.Encode(), at, a, q.Get("redirect_uri"))
	} else {
		err = db.BeginAccess(ctx, key, string(i.SessionRef), ConsentProof(proof, string(i.Subject)), q.Encode(), at, a, q.Get("redirect_uri"))
	}
	if err != nil {
		return "", "", err
	}
	if silent {
		approval.ID = id
		dest, err := f.issue(ctx, approval)
		return id, dest, err
	}
	return id, f.Action + "?id=" + id, nil
}

func (f *Flow) Login(ctx context.Context, id, proof string, i model.Identity) (string, error) {
	return f.login(ctx, id, id, proof, i)
}
func (f *Flow) login(ctx context.Context, handle, id, proof string, i model.Identity) (string, error) {
	key := Digest(handle)
	st, found, err := f.DB.PeekLogin(ctx, key, proof)
	if err != nil {
		return "", err
	}
	if !found || st.Issuer != f.DB.Issuer || st.Audience != f.Audience {
		return "", model.ErrDenied
	}
	if err := checkLogin(id, &st, i); err != nil {
		return "", err
	}
	q, err := url.ParseQuery(st.Query)
	if err != nil || q.Get("client_id") != string(st.ClientID) {
		return "", model.ErrDenied
	}
	cl, err := f.client(ctx, q)
	if err != nil {
		return "", err
	}
	if cl.Revision != st.ClientRevision {
		return "", &model.Denial{Reason: model.ReasonClientChanged}
	}
	_, dest, err := f.offer(ctx, cl, q, st.At, i, key, proof)
	if err != nil {
		return "", err
	}

	return dest, nil
}

func (s *Service) bound(ctx context.Context, ref string, a model.Access) error {
	return model.Check(ctx, model.WithSession(s.Policy, s.Status, model.SessionRef(ref)), a)
}

func (f *Service) client(ctx context.Context, q url.Values) (model.Client, error) {
	cl, ok, err := ledger.ResolveClient(ctx, f.DB.Registry, model.ClientID(q.Get("client_id")))
	if err != nil {
		return model.Client{}, err
	}
	if !ok || !cl.MatchesRedirect(q.Get("redirect_uri")) || !cl.Allows(model.GrantTypeAuthorizationCode, f.Audience, strings.Split(q.Get("scope"), " ")) {
		return model.Client{}, model.ErrDenied
	}
	return cl, nil
}

func (f *Service) pending(ctx context.Context, id, subjectProof string, i model.Identity) (Approval, error) {
	if !i.SatisfiesAuth("", false, nil, time.Now()) {
		return Approval{}, model.ErrDenied
	}
	key := Digest(id)
	raw, at, err := f.DB.Pending(ctx, key, string(i.SessionRef), subjectProof)
	if err != nil {
		return Approval{}, err
	}
	q, err := url.ParseQuery(raw)
	if err != nil || raw == "" {
		return Approval{}, model.ErrDenied
	}
	cl, err := f.client(ctx, q)
	if err != nil {
		return Approval{}, err
	}
	a := model.Access{ClientID: cl.ID, ClientRevision: cl.Revision, Audience: f.Audience, Subject: i.Subject, Scopes: strings.Split(q.Get("scope"), " ")}
	if err := f.bound(ctx, string(i.SessionRef), a); err != nil {
		return Approval{}, err
	}
	return Approval{ID: id, Query: q, At: at, Client: cl, Identity: i, Access: a}, nil
}

func (f *Service) selectScopes(ctx context.Context, a *Approval, d model.GrantDecision) error {
	if !d.ValidFor(a.Access.Scopes) || d.Offline && !f.Offline || d.Remember && !f.Remember {
		return &model.Denial{Reason: model.ReasonScopeDenied}
	}
	a.Remember = d.Remember
	if slices.Equal(d.Scopes, a.Access.Scopes) {
		return nil
	}
	a.Access.Scopes = slices.Clone(d.Scopes)
	return f.bound(ctx, string(a.Identity.SessionRef), a.Access)
}

func (f *Flow) Accept(ctx context.Context, id, proof string, i model.Identity, d model.GrantDecision) (string, error) {
	a, err := f.pending(ctx, id, ConsentProof(proof, string(i.Subject)), i)
	if err != nil {
		return "", err
	}
	if err = f.selectScopes(ctx, &a, d); err != nil {
		return "", err
	}
	return f.issue(ctx, a)
}
func (f *Flow) Refuse(ctx context.Context, id, proof string, i model.Identity) (string, error) {
	a, err := f.pending(ctx, id, ConsentProof(proof, string(i.Subject)), i)
	if err != nil {
		return "", err
	}
	return f.DB.Deny(ctx, Digest(id), string(i.SessionRef), ConsentProof(proof, string(i.Subject)), a.Query.Get("redirect_uri"), a.Query.Get("state"))
}

// Native public clients always require interactive consent. Both lookup and
// saving must refer to the same registration that was shown to the user.
func (f *Flow) rememberedConsent(ctx context.Context, subject string, client model.Client) (model.ConsentKey, model.RememberedConsent, error) {
	if client.Public && slices.ContainsFunc(client.RedirectURIs, func(u string) bool { return !strings.HasPrefix(u, "https://") }) {
		return model.ConsentKey{}, model.RememberedConsent{}, nil
	}
	key, ok, err := f.DB.ConsentKeyFor(ctx, subject, string(client.ID), f.Audience)
	if err != nil || !ok || key.ClientRevision != client.Revision {
		return model.ConsentKey{}, model.RememberedConsent{}, err
	}
	rc, found, err := f.Consents.Find(ctx, key)
	if !found {
		rc = model.RememberedConsent{}
	}
	return key, rc, err
}

func (f *Flow) saveRememberedConsent(ctx context.Context, subject string, client model.Client, approved []string) {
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
	_ = f.Consents.Save(ctx, key, model.RememberedConsent{
		Scopes:    merged,
		ExpiresAt: now.Add(f.ConsentTTL),
	})
}

func (f *Flow) Issued(ctx context.Context, code string, a Approval) {
	if a.Remember && f.Consents != nil {
		f.saveRememberedConsent(ctx, string(a.Identity.Subject), a.Client, a.Access.Scopes)
	}
	if f.Notify != nil {
		f.Notify(ctx, model.GrantID(code), a.Access)
	}
}

// Native OP callbacks run after the consent POST. This marker is not a code.
// The ledger still consumes the pending interaction atomically at SaveAuthCode.
func (f *Flow) issue(ctx context.Context, a Approval) (string, error) {
	if f.Callback == nil {
		return f.IssueCode(ctx, a)
	}
	verifier := RandomToken()
	dest, err := url.Parse(f.Callback(ctx, a.ID))
	if err != nil {
		return "", err
	}
	q := dest.Query()
	q.Set("verifier", verifier)
	dest.RawQuery = q.Encode()
	key := Digest(a.ID)
	decision := model.GrantDecision{Scopes: a.Access.Scopes, Remember: a.Remember, Offline: slices.Contains(a.Access.Scopes, "offline_access")}
	err = f.DB.Store.Update(ctx, func(t store.Tx) error {
		i, err := t.Interaction(ctx, model.InteractionID(key))
		if errors.Is(err, model.ErrNotFound) && !errors.Is(err, model.ErrCommitUnknown) {
			return model.ErrDenied
		}
		if err != nil {
			return err
		}
		if i.Consent == nil || i.Consent.Confirmation != nil || !time.Now().Before(i.ExpiresAt) || i.Consent.Grant.SessionRef != model.SessionRef(a.Identity.SessionRef) {
			return model.ErrDenied
		}
		i.Consent.Confirmation = &model.Confirmation{Verifier: model.Digest(Digest(verifier)), SessionRef: i.Consent.Grant.SessionRef, Decision: decision}
		return t.PutInteraction(ctx, i)
	})
	if err != nil {
		return "", err
	}
	return dest.String(), nil
}

func (f *Flow) Confirmed(ctx context.Context, id, verifier, proof string, i model.Identity) (Approval, error) {
	if verifier == "" || id == "" || proof == "" {
		return Approval{}, model.ErrDenied
	}
	row, err := f.read(ctx, id)
	if err != nil {
		return Approval{}, err
	}
	if row.Consent == nil {
		return Approval{}, model.ErrDenied
	}
	m := row.Consent.Confirmation
	if m == nil || m.Verifier != model.Digest(Digest(verifier)) || m.SessionRef != i.SessionRef {
		return Approval{}, model.ErrDenied
	}
	a, err := f.pending(ctx, id, ConsentProof(proof, string(i.Subject)), i)
	if err != nil {
		return Approval{}, err
	}
	if err = f.selectScopes(ctx, &a, m.Decision); err != nil {
		return Approval{}, err
	}
	return a, nil
}

// Form checks the initiating browser before returning any display fields.
func (f *Flow) Form(ctx context.Context, id, proof string, current func() (model.Identity, error)) (model.Prompt, error) {
	row, err := f.read(ctx, id)
	if err != nil {
		return model.Prompt{}, err
	}
	if row.Resume != nil {
		return model.Prompt{}, model.ErrDenied
	}
	if st := row.Login; st != nil {
		if st.Browser != proof {
			return model.Prompt{}, model.ErrDenied
		}
	} else {
		who, err := current()
		if err != nil {
			return model.Prompt{}, err
		}
		g := row.Consent.Grant
		if g.Subject != who.Subject || g.SessionRef != who.SessionRef || row.Consent.Proof != ConsentProof(proof, string(who.Subject)) {
			return model.Prompt{}, model.ErrDenied
		}
	}
	return f.prompt(ctx, id, row)
}
