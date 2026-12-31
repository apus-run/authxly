package zitadel

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/check"
	"github.com/apus-run/authxly/internal/protocol"
	"github.com/apus-run/authxly/internal/ssohttp"
)

// Storage overlays the authorization code + S256 flow on native OP services.
// Configure only confidential code clients with opaque access tokens.
// Use a separate namespace per engine and issuer.
type Storage struct {
	op.Storage
	deps     protocol.Host
	db       protocol.Engine
	audience string
}

var _ op.Storage = (*Storage)(nil)

func NewStorage(base op.Storage, a *ax.Authority, browser ax.Browser) (*Storage, error) {
	h, err := protocol.Bind(a, browser)
	if err != nil {
		return nil, err
	}
	audience := h.Audience
	if check.Nil(base) || audience == "" {
		return nil, ax.ErrInvalid
	}
	if err := ssohttp.Validate(h); err != nil {
		return nil, err
	}
	if h.Tokens.AllowService != nil || h.Tokens.Refresh != nil {
		return nil, fmt.Errorf("zitadel: ledger storage supports code flow only: %w", ax.ErrInvalid)
	}
	h.ClientRegistry = h.Registry()
	if check.Nil(h.ClientRegistry) {
		return nil, fmt.Errorf("zitadel: missing ClientRegistry: %w", ax.ErrInvalid)
	}
	if static, ok := h.ClientRegistry.(*ax.StaticClients); ok && static.HasPublicClients() {
		return nil, fmt.Errorf("zitadel: only confidential clients are supported: %w", ax.ErrInvalid)
	}
	return &Storage{base, h, h.Engine(), audience}, nil
}

type browserKey struct{}

type browserState struct {
	w    http.ResponseWriter
	r    *http.Request
	flow *ssohttp.Flow
	dest string
}

func browser(flow *ssohttp.Flow, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bs := &browserState{w: w, r: r, flow: flow}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), browserKey{}, bs)))
	})
}

type request struct {
	oidc.AuthRequest
	ID       string
	Identity ax.Identity
	codeHash string
	approved bool
}

func (r *request) GetID() string          { return r.ID }
func (r *request) GetSubject() string     { return string(r.Identity.Subject) }
func (r *request) GetClientID() string    { return r.ClientID }
func (r *request) GetScopes() []string    { return slices.Clone(r.Scopes) }
func (r *request) GetAudience() []string  { return []string{r.ClientID} }
func (r *request) GetAuthTime() time.Time { return r.Identity.AuthTime }
func (r *request) GetACR() string         { return r.Identity.ACR }
func (r *request) GetAMR() []string       { return slices.Clone(r.Identity.AMR) }
func (r *request) Done() bool             { return r.approved }
func (r *request) GetCodeChallenge() *oidc.CodeChallenge {
	return &oidc.CodeChallenge{Challenge: r.CodeChallenge, Method: r.CodeChallengeMethod}
}
func hash(v string) string { return ssohttp.Digest(v) }
func (s *Storage) check(c context.Context, r *request) error {
	return s.deps.Bound(c, string(r.Identity.SessionRef), ax.Access{Subject: ax.SubjectID(r.GetSubject()), ClientID: ax.ClientID(r.ClientID), Audience: s.audience, Scopes: r.GetScopes()})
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
	bs, _ := c.Value(browserKey{}).(*browserState)
	if bs == nil || hint != "" {
		return nil, ax.ErrDenied
	}
	params := url.Values{
		"client_id": {q.ClientID}, "redirect_uri": {q.RedirectURI}, "state": {q.State},
		"scope": {strings.Join(q.Scopes, " ")}, "nonce": {q.Nonce}, "prompt": {strings.Join(q.Prompt, " ")},
		"code_challenge": {q.CodeChallenge}, "response_mode": {string(q.ResponseMode)},
	}
	if q.MaxAge != nil {
		params.Set("max_age", strconv.FormatUint(uint64(*q.MaxAge), 10))
	}
	id, dest, err := bs.flow.Start(bs.w, bs.r.WithContext(c), cl, params, time.Now())
	switch err {
	case nil:
		bs.dest = dest
		return &request{AuthRequest: *q, ID: id}, nil
	case ax.ErrInvalid:
		return nil, oidc.ErrInvalidRequest()
	case ssohttp.ErrLoginRequired:
		return nil, oidc.ErrLoginRequired()
	case ssohttp.ErrConsentRequired:
		return nil, &oidc.Error{ErrorType: "consent_required"}
	default:
		if ax.IsDenied(err) {
			return nil, oidc.ErrAccessDenied()
		}
		return nil, oidc.ErrServerError()
	}
}

func (s *Storage) AuthRequestByID(c context.Context, id string) (op.AuthRequest, error) {
	bs, _ := c.Value(browserKey{}).(*browserState)
	if bs == nil {
		return nil, ax.ErrDenied
	}
	a, err := bs.flow.Confirmed(bs.r.WithContext(c), id)
	if err != nil {
		return nil, dependencyError(c, err)
	}
	q := a.Query
	return &request{ID: id, Identity: a.Identity, approved: true, AuthRequest: oidc.AuthRequest{
		ClientID: string(a.Client.ID), RedirectURI: q.Get("redirect_uri"), State: q.Get("state"),
		Nonce: q.Get("nonce"), ResponseType: oidc.ResponseTypeCode, ResponseMode: oidc.ResponseMode(q.Get("response_mode")),
		Scopes: a.Access.Scopes, CodeChallenge: q.Get("code_challenge"), CodeChallengeMethod: "S256",
	}}, nil
}

// The OP needs only these protocol values to reconstruct the code request.
// Identity, client, redirect and scope are supplied by the ledger.
type codeData struct {
	InteractionID, Nonce, Challenge string
	AuthTime                        time.Time
	ACR                             string
	AMR                             []string
}

func (s *Storage) SaveAuthCode(c context.Context, id, code string) error {
	bs, _ := c.Value(browserKey{}).(*browserState)
	if bs == nil {
		return ax.ErrDenied
	}
	a, e := bs.flow.Confirmed(bs.r.WithContext(c), id)
	if e != nil {
		return dependencyError(c, e)
	}
	b, e := json.Marshal(codeData{InteractionID: id, Nonce: a.Query.Get("nonce"), Challenge: a.Query.Get("code_challenge"), AuthTime: a.Identity.AuthTime, ACR: a.Identity.ACR, AMR: a.Identity.AMR})
	if e != nil {
		return e
	}
	ok, e := s.db.ApproveScopes(c, hash(code), string(a.Identity.SessionRef), b, hash(id), a.Access.Scopes)
	if e != nil {
		return dependencyError(c, e)
	}
	if !ok {
		return ax.ErrDenied
	}
	bs.flow.Issued(c, hash(code), a)
	return nil
}
func (s *Storage) DeleteAuthRequest(c context.Context, id string) error {
	// The OP calls this after Publish. A failed cleanup cannot undo issuance.
	if err := s.deps.Store.Update(c, func(t ax.Tx) error { return t.DeleteInteraction(c, ax.InteractionID(hash(id))) }); err != nil {
		if errors.Is(err, ax.ErrCommitUnknown) {
			return dependencyError(c, err)
		}
		return oidc.ErrServerError()
	}
	return nil
}
func (s *Storage) AuthRequestByCode(c context.Context, code string) (op.AuthRequest, error) {
	g, b, err := s.db.CodeGrant(c, hash(code))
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
	r.Identity.ACR, r.Identity.AMR = data.ACR, data.AMR
	r.ClientID = string(g.ClientID)
	r.Identity.Subject = g.Subject
	r.Identity.SessionRef = g.SessionRef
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
	ok, e := s.db.Publish(c, r.codeHash, string(r.Identity.SessionRef), hash(id))
	if e != nil {
		return "", time.Time{}, dependencyError(c, e)
	}
	if !ok {
		return "", time.Time{}, oidc.ErrInvalidGrant()
	}
	return id, exp, nil
}
func (s *Storage) SetUserinfoFromToken(c context.Context, u *oidc.UserInfo, id, sub, origin string) error {
	token, err := s.db.InspectAccessToken(c, hash(id))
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
	custom, err := s.deps.ResolveClaims(c, ax.ClaimsRequest{
		Subject:       ax.SubjectID(sub),
		ClientID:      ax.ClientID(client),
		Audience:      s.audience,
		GrantedScopes: scopes,
		Target:        ax.ClaimsTargetUserInfo,
	})
	if err != nil {
		return dependencyError(c, err)
	}
	if name, ok := custom["name"].(string); ok {
		u.Name = name
	}
	if mail, ok := custom["email"].(string); ok {
		u.Email = mail
	}
	if verified, ok := custom["email_verified"].(bool); ok {
		u.EmailVerified = oidc.Bool(verified)
	}
	delete(custom, "name")
	delete(custom, "email")
	delete(custom, "email_verified")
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

func (s *Storage) AuthorizeClientIDSecret(ctx context.Context, clientID, clientSecret string) error {
	if err := s.deps.VerifyClient(ctx, clientID, clientSecret); err != nil {
		return dependencyError(ctx, err)
	}
	return nil
}
