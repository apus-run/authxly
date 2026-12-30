package zitadel

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/apus-run/authxly/internal/check"
	"github.com/apus-run/authxly/internal/ssohttp"
)

// Storage overlays the pre-authenticated code + S256 flow on native OP services.
// Configure only confidential code clients with opaque access tokens.
// Use a separate namespace per engine and issuer. Mount Browser around the OP.
type Storage struct {
	op.Storage
	deps     ax.Dependencies
	db       ax.Ledger
	audience string
}

var _ op.Storage = (*Storage)(nil)

func NewStorage(base op.Storage, h ax.Dependencies, audience string) (*Storage, error) {
	if check.Nil(base) || audience == "" {
		return nil, ax.ErrDenied
	}
	if err := check.Host(h.Store, h.Login, h.Status, h.Policy); err != nil {
		return nil, err
	}
	if check.Nil(h.ClientRegistry) {
		return nil, errors.New("zitadel: missing ClientRegistry")
	}
	if static, ok := h.ClientRegistry.(*ax.StaticClients); ok && static.HasPublicClients() {
		return nil, errors.New("zitadel: only confidential clients are supported")
	}
	return &Storage{base, h, ax.Ledger{Store: h.Store, Registry: h.ClientRegistry}, audience}, nil
}

func (s *Storage) ledger(c context.Context) ax.Ledger {
	l := s.db
	l.Issuer = op.IssuerFromContext(c)
	return l
}

type browserKey struct{}

type browserState struct {
	w http.ResponseWriter
	r *http.Request
}

func (s *Storage) Browser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), browserKey{}, browserState{w: w, r: r})))
	})
}

func (s *Storage) browser(c context.Context) (browserState, bool) {
	bs, ok := c.Value(browserKey{}).(browserState)
	return bs, ok && bs.r != nil
}

func (s *Storage) ensureBrowserHash(c context.Context) (string, bool) {
	bs, ok := s.browser(c)
	if !ok || bs.w == nil {
		return "", false
	}
	return ssohttp.EnsureBrowserCookie(bs.w, bs.r), true
}

func (s *Storage) readBrowserHash(c context.Context) (string, bool) {
	bs, ok := s.browser(c)
	if !ok {
		return "", false
	}
	return ssohttp.ReadBrowserCookie(bs.r)
}

func (s *Storage) current(c context.Context) (ax.Identity, error) {
	bs, ok := s.browser(c)
	if !ok {
		return ax.Identity{}, ax.ErrDenied
	}
	i, e := s.deps.Login.Current(bs.r.WithContext(c))
	if e != nil && !ax.IsDenied(e) && !errors.Is(e, http.ErrNoCookie) {
		return ax.Identity{}, oidc.ErrServerError()
	}
	if e != nil || i.Subject == "" || i.SessionRef == "" || i.AuthTime.IsZero() {
		return ax.Identity{}, ax.ErrDenied
	}
	return i, nil
}

func pendingProof(sub, browserHash string) string {
	return sub + ":" + browserHash
}

type request struct {
	oidc.AuthRequest
	ID       string
	CSRF     string `json:",omitempty"`
	Identity ax.Identity
	codeHash string
	approved bool
}

func (r *request) GetID() string          { return r.ID }
func (r *request) GetSubject() string     { return r.Identity.Subject }
func (r *request) GetClientID() string    { return r.ClientID }
func (r *request) GetScopes() []string    { return slices.Clone(r.Scopes) }
func (r *request) GetAudience() []string  { return []string{r.ClientID} }
func (r *request) GetAuthTime() time.Time { return r.Identity.AuthTime }
func (r *request) GetACR() string         { return "" }
func (r *request) GetAMR() []string       { return nil }
func (r *request) Done() bool             { return r.approved }
func (r *request) GetCodeChallenge() *oidc.CodeChallenge {
	return &oidc.CodeChallenge{Challenge: r.CodeChallenge, Method: r.CodeChallengeMethod}
}
func hash(v string) string { b := sha256.Sum256([]byte(v)); return hex.EncodeToString(b[:]) }
func (s *Storage) check(c context.Context, r *request) error {
	return s.deps.Bound(c, r.Identity.SessionRef, ax.Access{Subject: r.GetSubject(), ClientID: r.ClientID, Audience: s.audience, Scopes: r.GetScopes()})
}
func (s *Storage) CreateAuthRequest(c context.Context, q *oidc.AuthRequest, hint string) (op.AuthRequest, error) {
	if q == nil || q.ResponseType != "code" || q.CodeChallengeMethod != "S256" || q.CodeChallenge == "" || q.Nonce == "" || !slices.Contains(q.Scopes, "openid") || slices.Contains(q.Scopes, "offline_access") || len(q.ACRValues) > 0 || q.IDTokenHint != "" || q.RequestParam != "" || q.LoginHint != "" {
		return nil, ax.ErrDenied
	}
	cl, found, err := s.deps.ResolveClient(c, q.ClientID)
	if err != nil {
		return nil, oidc.ErrServerError()
	}
	if !found || cl.Public || !cl.Allows(ax.GrantTypeAuthorizationCode, s.audience, q.Scopes) || !cl.MatchesRedirect(q.RedirectURI) {
		return nil, oidc.ErrAccessDenied()
	}
	force, _, none, pErr := ssohttp.ParsePrompt(strings.Join(q.Prompt, " "))
	if pErr != nil {
		return nil, oidc.ErrInvalidRequest()
	}
	var maxAge *time.Duration
	if q.MaxAge != nil {
		d := time.Duration(*q.MaxAge) * time.Second
		if d < 0 {
			return nil, oidc.ErrInvalidRequest()
		}
		maxAge = &d
	}
	browserHash, ok := s.ensureBrowserHash(c)
	if !ok {
		return nil, ax.ErrDenied
	}
	i, e := s.current(c)
	if e != nil && !ax.IsDenied(e) {
		return nil, e
	}
	authenticated := e == nil && (hint == "" || hint == i.Subject) && i.SatisfiesAuth("", force, maxAge, time.Now())

	if none {
		if !authenticated {
			return nil, oidc.ErrLoginRequired()
		}
		if err := s.deps.Bound(c, i.SessionRef, ax.Access{Subject: i.Subject, ClientID: q.ClientID, Audience: s.audience, Scopes: slices.Clone(q.Scopes)}); err != nil {
			if ax.IsDenied(err) {
				return nil, oidc.ErrAccessDenied()
			}
			return nil, oidc.ErrServerError()
		}
		return nil, &oidc.Error{ErrorType: "consent_required"}
	}

	if !authenticated {
		if s.deps.BeginLogin == nil {
			return nil, ax.ErrDenied
		}
		needForce := force || (maxAge != nil && *maxAge == 0)
		r := &request{AuthRequest: *q, ID: rand.Text(), CSRF: rand.Text()}
		b, err := json.Marshal(r)
		if err != nil {
			return nil, err
		}
		if err := s.ledger(c).BeginLogin(c, hash(r.ID), browserHash, cl, string(b), needForce, maxAge, time.Now()); err != nil {
			return nil, dependencyError(c, err)
		}
		return r, nil
	}

	i.ReauthenticatedFor = ""
	r := &request{AuthRequest: *q, ID: rand.Text(), CSRF: rand.Text(), Identity: i}
	if e = s.check(c, r); e != nil {
		if ax.IsDenied(e) {
			return nil, oidc.ErrAccessDenied()
		}
		return nil, oidc.ErrServerError()
	}
	b, e := json.Marshal(r)
	if e != nil {
		return nil, e
	}
	if e = s.ledger(c).BeginAccess(c, hash(r.ID), i.SessionRef, pendingProof(i.Subject, browserHash), string(b), time.Now(), ax.Access{ClientRevision: cl.Revision, Subject: i.Subject, ClientID: r.ClientID, Audience: s.audience, Scopes: r.GetScopes()}, r.RedirectURI); e != nil {
		return nil, dependencyError(c, e)
	}
	return r, nil
}

// InspectLogin checks whether authRequestID requires host login or reauthentication.
func (s *Storage) InspectLogin(c context.Context, id string) (ax.LoginRequest, bool, error) {
	browserHash, ok := s.readBrowserHash(c)
	if !ok {
		return ax.LoginRequest{}, false, nil
	}
	st, found, err := s.ledger(c).PeekLogin(c, hash(id), browserHash)
	if err != nil || !found {
		return ax.LoginRequest{}, false, err
	}
	return ax.LoginRequest{InteractionID: id, ClientID: st.ClientID, Force: st.Force, MaxAge: st.MaxAge}, true, nil
}

// CompleteLogin binds a newly authenticated or reauthenticated session to a pending login interaction.
func (s *Storage) CompleteLogin(c context.Context, id string) error {
	browserHash, ok := s.readBrowserHash(c)
	if !ok {
		return ax.ErrDenied
	}
	st, found, err := s.ledger(c).PeekLogin(c, hash(id), browserHash)
	if err != nil {
		return err
	}
	if !found {
		return ax.ErrDenied
	}
	i, err := s.current(c)
	if err != nil {
		return err
	}
	if !i.SatisfiesAuth(id, st.Force, st.MaxAge, time.Now()) {
		return ax.ErrDenied
	}
	var r request
	if json.Unmarshal([]byte(st.Query), &r) != nil || r.ID != id {
		return ax.ErrDenied
	}
	i.ReauthenticatedFor = ""
	r.Identity = i
	if err := s.check(c, &r); err != nil {
		return err
	}
	b, err := json.Marshal(&r)
	if err != nil {
		return err
	}
	access := ax.Access{Subject: i.Subject, ClientID: r.ClientID, Audience: s.audience, Scopes: r.GetScopes()}
	return s.ledger(c).CompleteLogin(c, hash(id), browserHash, hash(id), i.SessionRef, pendingProof(i.Subject, browserHash), string(b), st.At, access, r.RedirectURI)
}

func (s *Storage) pending(c context.Context, id string) (*request, error) {
	browserHash, ok := s.readBrowserHash(c)
	if !ok {
		return nil, ax.ErrDenied
	}
	i, e := s.current(c)
	if e != nil {
		return nil, e
	}
	body, _, e := s.ledger(c).Pending(c, hash(id), i.SessionRef, pendingProof(i.Subject, browserHash))
	if e != nil {
		return nil, e
	}
	var r request
	if json.Unmarshal([]byte(body), &r) != nil || r.ID != id || r.Identity.SessionRef != i.SessionRef || r.GetSubject() != i.Subject {
		return nil, ax.ErrDenied
	}
	return &r, s.check(c, &r)
}

// Inspect returns the current session's consent view. Never cache it.
func (s *Storage) Inspect(c context.Context, id string) (ax.Consent, error) {
	r, e := s.pending(c, id)
	if e != nil {
		return ax.Consent{}, e
	}
	return ax.Consent{ID: id, CSRF: r.CSRF, ClientID: r.ClientID, Subject: r.GetSubject(), Scopes: r.GetScopes()}, nil
}

// Confirm requires a same-origin POST and explicit approval at the host.
func (s *Storage) Confirm(c context.Context, id, csrf string) error {
	r, e := s.pending(c, id)
	if e != nil {
		return e
	}
	if csrf == "" || subtle.ConstantTimeCompare([]byte(csrf), []byte(r.CSRF)) != 1 {
		return ax.ErrDenied
	}
	return s.db.Store.Update(c, func(t ax.Tx) error {
		k := hash(id)
		if _, err := t.Get(c, "p/"+k); err != nil {
			return err
		}
		if _, err := t.Get(c, "confirmed/"+k); err == nil {
			return ax.ErrDenied
		} else if !errors.Is(err, ax.ErrNotFound) {
			return err
		}
		return t.Set(c, "confirmed/"+k, []byte(r.Identity.SessionRef))
	})
}
func (s *Storage) AuthRequestByID(c context.Context, id string) (op.AuthRequest, error) {
	r, e := s.pending(c, id)
	if e != nil {
		return nil, dependencyError(c, e)
	}
	b, e := ax.Get(c, s.db.Store, "confirmed/"+hash(id))
	if e != nil && !errors.Is(e, ax.ErrNotFound) {
		return nil, dependencyError(c, e)
	}
	if e != nil || string(b) != r.Identity.SessionRef {
		return nil, ax.ErrDenied
	}
	r.approved = true
	r.CSRF = ""
	return r, nil
}

// The OP needs only these protocol values to reconstruct the code request.
// Identity, client, redirect and scope are supplied by the ledger.
type codeData struct {
	InteractionID, Nonce, Challenge string
	AuthTime                        time.Time
}

func (s *Storage) SaveAuthCode(c context.Context, id, code string) error {
	a, e := s.AuthRequestByID(c, id)
	if e != nil {
		return e
	}
	r := a.(*request)
	b, e := json.Marshal(codeData{InteractionID: r.ID, Nonce: r.Nonce, Challenge: r.CodeChallenge, AuthTime: r.Identity.AuthTime})
	if e != nil {
		return e
	}
	ok, e := s.ledger(c).Approve(c, hash(code), r.Identity.SessionRef, b, hash(id))
	if e != nil {
		return dependencyError(c, e)
	}
	if !ok {
		return ax.ErrDenied
	}
	s.deps.NotifyGrantIssued(c, hash(code), ax.Access{Subject: a.GetSubject(), ClientID: a.GetClientID(), Audience: s.audience, Scopes: a.GetScopes()})
	return nil
}
func (s *Storage) DeleteAuthRequest(c context.Context, id string) error {
	// The OP calls this after Publish. A failed cleanup cannot undo issuance.
	if err := s.db.Store.Update(c, func(t ax.Tx) error { return t.Delete(c, "confirmed/"+hash(id)) }); err != nil {
		if errors.Is(err, ax.ErrCommitUnknown) {
			return dependencyError(c, err)
		}
		return oidc.ErrServerError()
	}
	return nil
}
func (s *Storage) AuthRequestByCode(c context.Context, code string) (op.AuthRequest, error) {
	g, b, err := s.ledger(c).CodeGrant(c, hash(code))
	if err != nil {
		return nil, dependencyError(c, err)
	}
	var data codeData
	if g.ID == "" || g.GrantType != ax.GrantTypeAuthorizationCode || g.Audience != s.audience || json.Unmarshal(b, &data) != nil || data.InteractionID == "" || data.Nonce == "" || data.Challenge == "" || data.AuthTime.IsZero() {
		return nil, ax.ErrDenied
	}
	var r request
	r.ID = data.InteractionID
	r.Nonce = data.Nonce
	r.CodeChallenge = data.Challenge
	r.CodeChallengeMethod = "S256"
	r.ResponseType = oidc.ResponseTypeCode
	r.Identity.AuthTime = data.AuthTime
	r.ClientID = string(g.ClientID)
	r.Identity.Subject = string(g.Subject)
	r.Identity.SessionRef = string(g.SessionRef)
	r.Scopes = g.Scopes
	r.RedirectURI = g.RedirectURI
	r.approved = true
	r.codeHash = hash(code)
	if err = s.check(c, &r); err != nil {
		return nil, dependencyError(c, err)
	}
	return &r, nil
}
func (s *Storage) CreateAccessToken(c context.Context, q op.TokenRequest) (string, time.Time, error) {
	r, ok := q.(*request)
	if !ok || r.codeHash == "" {
		return "", time.Time{}, ax.ErrDenied
	}
	if err := s.check(c, r); err != nil {
		return "", time.Time{}, dependencyError(c, err)
	}
	// The OP asks for the ID token key after Publish. Resolve it once
	// before consuming the code so a key outage leaves the code usable.
	if state := endpoint(c); state != nil {
		key, err := s.SigningKey(c)
		if err != nil {
			return "", time.Time{}, dependencyError(c, err)
		}
		state.signingKey = key
	}
	id := rand.Text()
	exp := time.Now().Add(599 * time.Second)
	ok, e := s.ledger(c).Publish(c, r.codeHash, r.Identity.SessionRef, hash(id))
	if e != nil {
		return "", time.Time{}, dependencyError(c, e)
	}
	if !ok {
		return "", time.Time{}, oidc.ErrInvalidGrant()
	}
	return id, exp, nil
}
func (s *Storage) SetUserinfoFromToken(c context.Context, u *oidc.UserInfo, id, sub, origin string) error {
	token, err := s.ledger(c).InspectAccessToken(c, hash(id))
	if err != nil {
		return dependencyError(c, err)
	}
	if token.ID == "" || sub != string(token.Subject) || origin != "" || token.Audience != s.audience || !slices.Contains(token.Scopes, "openid") {
		return ax.ErrDenied
	}
	if err = s.deps.Bound(c, string(token.SessionRef), token.Access()); err != nil {
		return dependencyError(c, err)
	}
	return s.SetUserinfoFromScopes(c, u, sub, string(token.ClientID), token.Scopes)
}
func (s *Storage) SetUserinfoFromScopes(c context.Context, u *oidc.UserInfo, sub, client string, scopes []string) error {
	u.Subject = sub
	claims, err := s.deps.UserClaims(c, sub, client, scopes)
	if err != nil {
		return dependencyError(c, err)
	}
	if claims.Name != "" {
		u.Name = claims.Name
	}
	if claims.Email != "" {
		u.Email = claims.Email
	}
	if claims.EmailVerified != nil {
		u.EmailVerified = oidc.Bool(*claims.EmailVerified)
	}
	custom, err := s.deps.CustomClaims(c, ax.ClaimsRequest{
		Subject:       sub,
		ClientID:      client,
		Audience:      s.audience,
		GrantedScopes: scopes,
		Target:        ax.ClaimsTargetUserInfo,
	})
	if err != nil {
		return dependencyError(c, err)
	}
	for k, v := range custom {
		u.AppendClaims(k, v)
	}
	return nil
}
func (s *Storage) CreateAccessAndRefreshTokens(context.Context, op.TokenRequest, string) (string, string, time.Time, error) {
	return "", "", time.Time{}, ax.ErrDenied
}
func (s *Storage) TokenRequestByRefreshToken(context.Context, string) (op.RefreshTokenRequest, error) {
	return nil, ax.ErrDenied
}
func (r *request) GetNonce() string { return r.Nonce }

// The native backend cannot manage grants issued by Ledger.
func (*Storage) RevokeToken(context.Context, string, string, string) *oidc.Error {
	return oidc.ErrRequestNotSupported()
}
func (*Storage) TerminateSession(context.Context, string, string) error { return ax.ErrDenied }
func (*Storage) SetIntrospectionFromToken(context.Context, *oidc.IntrospectionResponse, string, string, string) error {
	return ax.ErrDenied
}
func (*Storage) GetRefreshTokenInfo(context.Context, string, string) (string, string, error) {
	return "", "", ax.ErrDenied
}

// Deny requires the same authenticated, same-origin POST as Confirm.
func (s *Storage) Deny(c context.Context, id, csrf string) (string, error) {
	browserHash, ok := s.readBrowserHash(c)
	if !ok {
		return "", ax.ErrDenied
	}
	r, e := s.pending(c, id)
	if e != nil {
		return "", e
	}
	if csrf == "" || subtle.ConstantTimeCompare([]byte(csrf), []byte(r.CSRF)) != 1 {
		return "", ax.ErrDenied
	}
	return s.ledger(c).Deny(c, hash(id), r.Identity.SessionRef, pendingProof(r.Identity.Subject, browserHash), r.RedirectURI, r.State)
}

func (s *Storage) AuthorizeClientIDSecret(ctx context.Context, clientID, clientSecret string) error {
	if err := s.deps.VerifyClient(ctx, clientID, clientSecret); err != nil {
		return dependencyError(ctx, err)
	}
	return nil
}
