package interaction

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/apus-run/authxly/internal/ledger"
)

var (
	ErrLoginRequired   = errors.New("login_required")
	ErrConsentRequired = errors.New("consent_required")
)

// Flow adds provider hooks to the same service used by trusted host decisions.
type Flow struct {
	Service
	Action     string
	Consents   ledger.ConsentStore
	ConsentTTL time.Duration
	Notify     func(context.Context, string, ledger.Access)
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
	Client           ledger.Client
	Identity         ledger.Identity
	Access           ledger.Access
	At               time.Time
	Remember         bool
	LoginID, Browser string
}

func (f *Flow) Start(ctx context.Context, cl ledger.Client, q url.Values, at time.Time, proof string, i ledger.Identity) (string, string, error) {
	force, _, none, err := ParsePrompt(q.Get("prompt"))
	if err != nil {
		return "", "", ledger.ErrInvalid
	}
	age, err := ParseMaxAge(q.Get("max_age"))
	if err != nil {
		return "", "", ledger.ErrInvalid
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

func (f *Flow) offer(ctx context.Context, cl ledger.Client, q url.Values, at time.Time, i ledger.Identity, login, proof string) (string, string, error) {
	db := f.DB
	scopes := strings.Split(q.Get("scope"), " ")
	a := ledger.Access{Subject: i.Subject, ClientID: cl.ID, ClientRevision: cl.Revision, Audience: f.Audience, Scopes: scopes}
	d, err := ledger.Decide(ctx, ledger.WithSession(f.Policy, f.Status, i.SessionRef), a)
	if err != nil {
		return "", "", err
	}
	if slices.Contains(scopes, "openid") && !slices.Contains(d.Scopes, "openid") {
		return "", "", ledger.ErrDenied
	}
	a.Scopes = d.Scopes
	q.Set("scope", strings.Join(a.Scopes, " "))
	_, forceConsent, none, _ := ParsePrompt(q.Get("prompt"))
	silent := false
	if !forceConsent && f.Consents != nil && !slices.Contains(a.Scopes, "offline_access") {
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
		if err := f.bound(ctx, i.SessionRef, a); err != nil {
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
		err = db.CompleteLogin(ctx, login, proof, key, i.SessionRef, ConsentProof(proof, i.Subject), q.Encode(), at, a, q.Get("redirect_uri"))
	} else {
		err = db.BeginAccess(ctx, key, i.SessionRef, ConsentProof(proof, i.Subject), q.Encode(), at, a, q.Get("redirect_uri"))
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

func (f *Flow) Login(ctx context.Context, id, proof string, i ledger.Identity) (string, error) {
	return f.login(ctx, id, id, proof, i)
}
func (f *Flow) login(ctx context.Context, handle, id, proof string, i ledger.Identity) (string, error) {
	key := Digest(handle)
	st, found, err := f.DB.PeekLogin(ctx, key, proof)
	if err != nil {
		return "", err
	}
	if !found || st.Issuer != f.DB.Issuer || st.Audience != f.Audience {
		return "", ledger.ErrDenied
	}
	if err := checkLogin(id, &st, i); err != nil {
		return "", err
	}
	q, err := url.ParseQuery(st.Query)
	if err != nil || q.Get("client_id") != st.ClientID {
		return "", ledger.ErrDenied
	}
	cl, err := f.client(ctx, q)
	if err != nil {
		return "", err
	}
	if cl.Revision != st.ClientRevision {
		return "", &ledger.Denial{Reason: ledger.ReasonClientChanged}
	}
	_, dest, err := f.offer(ctx, cl, q, st.At, i, key, proof)
	if err != nil {
		return "", err
	}

	return dest, nil
}

func (s *Service) bound(ctx context.Context, ref string, a ledger.Access) error {
	return ledger.Check(ctx, ledger.WithSession(s.Policy, s.Status, ref), a)
}

func (f *Service) client(ctx context.Context, q url.Values) (ledger.Client, error) {
	cl, ok, err := ledger.ResolveClient(ctx, f.DB.Registry, q.Get("client_id"))
	if err != nil {
		return ledger.Client{}, err
	}
	if !ok || !cl.MatchesRedirect(q.Get("redirect_uri")) || !cl.Allows(ledger.GrantTypeAuthorizationCode, f.Audience, strings.Split(q.Get("scope"), " ")) {
		return ledger.Client{}, ledger.ErrDenied
	}
	return cl, nil
}

func (f *Service) pending(ctx context.Context, id, subjectProof string, i ledger.Identity) (Approval, error) {
	if !i.SatisfiesAuth("", false, nil, time.Now()) {
		return Approval{}, ledger.ErrDenied
	}
	key := Digest(id)
	raw, at, err := f.DB.Pending(ctx, key, i.SessionRef, subjectProof)
	if err != nil {
		return Approval{}, err
	}
	q, err := url.ParseQuery(raw)
	if err != nil || raw == "" {
		return Approval{}, ledger.ErrDenied
	}
	cl, err := f.client(ctx, q)
	if err != nil {
		return Approval{}, err
	}
	a := ledger.Access{ClientID: cl.ID, ClientRevision: cl.Revision, Audience: f.Audience, Subject: i.Subject, Scopes: strings.Split(q.Get("scope"), " ")}
	if err := f.bound(ctx, i.SessionRef, a); err != nil {
		return Approval{}, err
	}
	return Approval{ID: id, Query: q, At: at, Client: cl, Identity: i, Access: a}, nil
}

func (f *Service) selectScopes(ctx context.Context, a *Approval, d ledger.GrantDecision) error {
	if !d.ValidFor(a.Access.Scopes) || d.Offline && !f.Offline || d.Remember && !f.Remember {
		return &ledger.Denial{Reason: ledger.ReasonScopeDenied}
	}
	a.Remember = d.Remember
	if slices.Equal(d.Scopes, a.Access.Scopes) {
		return nil
	}
	a.Access.Scopes = slices.Clone(d.Scopes)
	return f.bound(ctx, a.Identity.SessionRef, a.Access)
}

func (f *Flow) Accept(ctx context.Context, id, proof string, i ledger.Identity, d ledger.GrantDecision) (string, error) {
	a, err := f.pending(ctx, id, ConsentProof(proof, i.Subject), i)
	if err != nil {
		return "", err
	}
	if err = f.selectScopes(ctx, &a, d); err != nil {
		return "", err
	}
	return f.issue(ctx, a)
}
func (f *Flow) Refuse(ctx context.Context, id, proof string, i ledger.Identity) (string, error) {
	a, err := f.pending(ctx, id, ConsentProof(proof, i.Subject), i)
	if err != nil {
		return "", err
	}
	return f.DB.Deny(ctx, Digest(id), i.SessionRef, ConsentProof(proof, i.Subject), a.Query.Get("redirect_uri"), a.Query.Get("state"))
}

// Native public clients always require interactive consent. Both lookup and
// saving must refer to the same registration that was shown to the user.
func (f *Flow) rememberedConsent(ctx context.Context, subject string, client ledger.Client) (ledger.ConsentKey, ledger.RememberedConsent, error) {
	if client.Public && slices.ContainsFunc(client.RedirectURIs, func(u string) bool { return !strings.HasPrefix(u, "https://") }) {
		return ledger.ConsentKey{}, ledger.RememberedConsent{}, nil
	}
	key, ok, err := f.DB.ConsentKeyFor(ctx, subject, client.ID, f.Audience)
	if err != nil || !ok || key.ClientRevision != client.Revision {
		return ledger.ConsentKey{}, ledger.RememberedConsent{}, err
	}
	rc, found, err := f.Consents.Find(ctx, key)
	if !found {
		rc = ledger.RememberedConsent{}
	}
	return key, rc, err
}

func (f *Flow) saveRememberedConsent(ctx context.Context, subject string, client ledger.Client, approved []string) {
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
	_ = f.Consents.Save(ctx, key, ledger.RememberedConsent{
		Scopes:    merged,
		ExpiresAt: now.Add(f.ConsentTTL),
	})
}

func (f *Flow) Issued(ctx context.Context, code string, a Approval) {
	if a.Remember && f.Consents != nil {
		f.saveRememberedConsent(ctx, a.Identity.Subject, a.Client, a.Access.Scopes)
	}
	if f.Notify != nil {
		f.Notify(ctx, code, a.Access)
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
	decision := ledger.GrantDecision{Scopes: a.Access.Scopes, Remember: a.Remember, Offline: slices.Contains(a.Access.Scopes, "offline_access")}
	err = f.DB.Store.Update(ctx, func(t ledger.Tx) error {
		i, err := t.Interaction(ctx, ledger.InteractionID(key))
		if errors.Is(err, ledger.ErrNotFound) && !errors.Is(err, ledger.ErrCommitUnknown) {
			return ledger.ErrDenied
		}
		if err != nil {
			return err
		}
		if i.Consent == nil || i.Consent.Confirmation != nil || !time.Now().Before(i.ExpiresAt) || i.Consent.Grant.SessionRef != ledger.SessionRef(a.Identity.SessionRef) {
			return ledger.ErrDenied
		}
		i.Consent.Confirmation = &ledger.Confirmation{Verifier: ledger.Digest(Digest(verifier)), SessionRef: i.Consent.Grant.SessionRef, Decision: decision}
		return t.PutInteraction(ctx, i)
	})
	if err != nil {
		return "", err
	}
	return dest.String(), nil
}

func (f *Flow) Confirmed(ctx context.Context, id, verifier, proof string, i ledger.Identity) (Approval, error) {
	if verifier == "" || id == "" || proof == "" {
		return Approval{}, ledger.ErrDenied
	}
	row, err := f.read(ctx, id)
	if err != nil {
		return Approval{}, err
	}
	if row.Consent == nil {
		return Approval{}, ledger.ErrDenied
	}
	m := row.Consent.Confirmation
	if m == nil || m.Verifier != ledger.Digest(Digest(verifier)) || string(m.SessionRef) != i.SessionRef {
		return Approval{}, ledger.ErrDenied
	}
	a, err := f.pending(ctx, id, ConsentProof(proof, i.Subject), i)
	if err != nil {
		return Approval{}, err
	}
	if err = f.selectScopes(ctx, &a, m.Decision); err != nil {
		return Approval{}, err
	}
	return a, nil
}

// Form checks the initiating browser before returning any display fields.
func (f *Flow) Form(ctx context.Context, id, proof string, current func() (ledger.Identity, error)) (Prompt, error) {
	row, err := f.read(ctx, id)
	if err != nil {
		return Prompt{}, err
	}
	if row.Resume != nil {
		return Prompt{}, ledger.ErrDenied
	}
	if st := row.Login; st != nil {
		if st.Browser != proof {
			return Prompt{}, ledger.ErrDenied
		}
	} else {
		who, err := current()
		if err != nil {
			return Prompt{}, err
		}
		g := row.Consent.Grant
		if string(g.Subject) != who.Subject || string(g.SessionRef) != who.SessionRef || row.Consent.Proof != ConsentProof(proof, who.Subject) {
			return Prompt{}, ledger.ErrDenied
		}
	}
	return f.prompt(ctx, id, row)
}
