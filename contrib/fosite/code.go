package fosite

import (
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v3"
	f "github.com/ory/fosite"
	"github.com/ory/fosite/compose"
	"github.com/ory/fosite/handler/openid"
	"github.com/ory/fosite/storage"
	"github.com/ory/fosite/token/jwt"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/protocol"
)

type snapshot struct {
	ID                                   string
	Requested                            time.Time
	Form                                 url.Values
	SID, ACR                             string
	AMR                                  []string
	AuthTime, AuthRequested, CodeExpires time.Time
}

func pack(r f.Requester) snapshot {
	form := url.Values{}
	for _, k := range []string{"nonce", "code_challenge", "code_challenge_method", "response_type"} {
		if v := r.GetRequestForm().Get(k); v != "" {
			form.Set(k, v)
		}
	}
	sess := r.GetSession().(*openid.DefaultSession)
	var sid string
	if sess.Claims != nil && sess.Claims.Extra != nil {
		if v, ok := sess.Claims.Extra["sid"].(string); ok {
			sid = v
		}
	}
	return snapshot{r.GetID(), r.GetRequestedAt(), form, sid, sess.Claims.AuthenticationContextClassReference, sess.Claims.AuthenticationMethodsReferences, sess.Claims.AuthTime, sess.Claims.RequestedAt, sess.GetExpiresAt(f.AuthorizeCode)}
}
func (s snapshot) restore(client f.Client, g ax.Grant) *f.Request {
	if s.Form == nil {
		s.Form = url.Values{}
	}
	s.Form.Set("client_id", string(g.ClientID))
	s.Form.Set("redirect_uri", g.RedirectURI)
	s.Form.Set("scope", strings.Join(g.Scopes, " "))
	sess := openid.NewDefaultSession()
	sess.Subject = string(g.Subject)
	sess.Claims.Subject = string(g.Subject)
	sess.Claims.AuthTime = s.AuthTime
	sess.Claims.AuthenticationContextClassReference = s.ACR
	sess.Claims.AuthenticationMethodsReferences = slices.Clone(s.AMR)
	sess.Claims.RequestedAt = s.AuthRequested
	if s.SID != "" {
		sess.Claims.Add("sid", s.SID)
	}
	sess.SetExpiresAt(f.AuthorizeCode, s.CodeExpires)
	return &f.Request{ID: s.ID, RequestedAt: s.Requested, Form: s.Form, Client: client, RequestedScope: g.Scopes, GrantedScope: g.Scopes, Session: sess}
}

type record struct{ Code, PKCE, OIDC snapshot }

func (c providerConfig) protocol(cl ax.Client, redirectURI string, active *ax.SigningKey) (f.OAuth2Provider, *storage.MemoryStore) {
	m := storage.NewMemoryStore()
	redirects := slices.Clone(cl.RedirectURIs)
	if !slices.Contains(redirects, redirectURI) && cl.MatchesRedirect(redirectURI) {
		redirects = append(redirects, redirectURI)
	}
	m.Clients[string(cl.ID)] = &f.DefaultClient{
		ID:            string(cl.ID),
		Public:        cl.Public,
		RedirectURIs:  redirects,
		GrantTypes:    []string{ax.GrantTypeAuthorizationCode},
		ResponseTypes: []string{"code"},
		Scopes:        slices.Clone(cl.Scopes),
	}
	cfg := &f.Config{
		GlobalSecret:          []byte(c.Secret),
		IDTokenIssuer:         c.Issuer,
		EnforcePKCE:           true,
		AuthorizeCodeLifespan: time.Minute,
		AccessTokenLifespan:   10 * time.Minute,
		IDTokenLifespan:       5 * time.Minute,
		ClientAuthenticationStrategy: func(reqCtx context.Context, r *http.Request, v url.Values) (f.Client, error) {
			entry, status, _ := c.formClient(r.WithContext(reqCtx), v)
			if status == http.StatusUnauthorized {
				return nil, f.ErrInvalidClient
			}
			if status != 0 {
				return nil, f.ErrServerError
			}
			if entry.ID != cl.ID || entry.Revision != cl.Revision || !slices.Contains(entry.GrantTypes, ax.GrantTypeAuthorizationCode) {
				return nil, f.ErrInvalidClient
			}
			return m.Clients[string(entry.ID)], nil
		},
	}
	getter := func(ctx context.Context) (any, error) {
		if active != nil {
			return &jose.JSONWebKey{Key: idSigner{ctx, *active}, KeyID: active.ID, Algorithm: active.Algorithm, Use: "sig"}, nil
		}
		return nil, ax.ErrInvalid
	}
	st := &compose.CommonStrategy{
		CoreStrategy:               compose.NewOAuth2HMACStrategy(cfg),
		OpenIDConnectTokenStrategy: compose.NewOpenIDConnectStrategy(getter, cfg),
		Signer:                     &jwt.DefaultSigner{GetPrivateKey: getter},
	}
	var strategy any = st
	if active != nil && active.Algorithm == ax.AlgEdDSA {
		strategy = &edStrategy{CommonStrategy: st}
	}
	return compose.Compose(cfg, m, strategy, compose.OAuth2AuthorizeExplicitFactory, compose.OpenIDConnectExplicitFactory, compose.OAuth2PKCEFactory), m
}

func (c providerConfig) redeem(w http.ResponseWriter, r *http.Request, db protocol.Engine, h protocol.Host, v url.Values) {
	// tokenHandler already checked grant_type. client_id and resource are optional.
	fields := 4
	if v.Has("resource") {
		fields++
	}
	if ids, ok := v["client_id"]; ok {
		if len(ids) != 1 || ids[0] == "" {
			w.WriteHeader(400)
			return
		}
		fields++
	}
	if len(v) != fields || len(v["code"]) != 1 || len(v["code_verifier"]) != 1 || len(v["redirect_uri"]) != 1 {
		w.WriteHeader(400)
		return
	}
	code := v.Get("code")
	ctx := r.Context()
	k := digest(code)
	reject := oauthErrorWriter(w)
	g, b, e := db.CodeGrant(ctx, k)
	ref := string(g.SessionRef)
	access := g.Access()
	open := slices.Contains(g.Scopes, "openid")
	if e != nil {
		reject(503, "temporarily_unavailable")
		return
	}
	if b == nil || g.GrantType != ax.GrantTypeAuthorizationCode {
		reject(400, "invalid_grant")
		return
	}
	var rec record
	if json.Unmarshal(b, &rec) != nil || rec.Code.ID == "" || rec.PKCE.ID != rec.Code.ID || open && rec.OIDC.ID != rec.Code.ID {
		reject(503, "temporarily_unavailable")
		return
	}
	var active *ax.SigningKey
	kid := ""
	if open {
		sk, err := ax.ResolveSigningKey(ctx, h.KeySet)
		if err != nil {
			reject(503, "temporarily_unavailable")
			return
		}
		active = &sk
		kid = sk.ID
	}
	entry, accepted, acceptErr := c.resolveClient(ctx, string(access.ClientID))
	if acceptErr != nil {
		reject(503, "temporarily_unavailable")
		return
	}
	if !accepted || !g.MatchesClient(entry) {
		reject(400, "invalid_grant")
		return
	}
	p, m := c.protocol(entry, g.RedirectURI, active)
	client := m.Clients[string(entry.ID)]
	signature := compose.NewOAuth2HMACStrategy(&f.Config{GlobalSecret: []byte(c.Secret)}).AuthorizeCodeSignature(ctx, code)
	oidcReq := rec.OIDC.restore(client, g)
	oidcSess := oidcReq.Session.(*openid.DefaultSession)
	oidcSess.IDTokenHeaders().Add("kid", kid)
	if m.CreateAuthorizeCodeSession(ctx, signature, rec.Code.restore(client, g)) != nil || m.CreatePKCERequestSession(ctx, signature, rec.PKCE.restore(client, g)) != nil || (open && m.CreateOpenIDConnectSession(ctx, code, oidcReq) != nil) {
		reject(503, "temporarily_unavailable")
		return
	}
	// Fosite reads PostForm. Give it the exact values validated above.
	r.PostForm = v
	ar, e := p.NewAccessRequest(ctx, r, openid.NewDefaultSession())
	if e != nil {
		if errors.Is(e, f.ErrServerError) {
			reject(503, "temporarily_unavailable")
			return
		}
		if errors.Is(e, f.ErrInvalidClient) {
			reject(401, "invalid_client")
			return
		}
		reject(400, "invalid_grant")
		return
	}
	if _, err := c.target(v, entry, g.Audience); err != nil {
		reject(400, "invalid_target")
		return
	}
	if err := c.consumeProof(r, db, h); err != nil {
		rejectGrant(w, err, "invalid_dpop_proof")
		return
	}
	if err := h.Bound(ctx, ref, access); err != nil {
		rejectGrant(w, err, "invalid_grant")
		return
	}
	if open && h.Claims != nil {
		extra, err := h.ResolveClaims(ctx, ax.ClaimsRequest{
			Subject:       access.Subject,
			ClientID:      access.ClientID,
			Audience:      access.Audience,
			GrantedScopes: access.Scopes,
			Target:        ax.ClaimsTargetIDToken,
		})
		if err != nil {
			reject(503, "temporarily_unavailable")
			return
		}
		for ck, cv := range extra {
			oidcSess.Claims.Add(ck, cv)
		}
	}
	res, e := p.NewAccessResponse(ctx, ar)
	if e != nil || len(m.AccessTokens) != 1 || len(m.RefreshTokens) != 0 || len(m.PKCES) != 0 || len(m.IDSessions) != 0 {
		reject(503, "temporarily_unavailable")
		return
	}
	var ok bool
	var refreshTok string
	if h.Tokens.Refresh != nil && slices.Contains(entry.GrantTypes, ax.GrantTypeRefreshToken) {
		refreshTok = random()
		offline := slices.Contains(access.Scopes, "offline_access")
		ttl := h.Tokens.Refresh.TTL(offline)
		res.SetExpiresIn(min(599*time.Second, ttl))
		ok, e = db.PublishWithRefresh(ctx, protocol.RefreshIssue{
			GrantID:               g.ID,
			SessionRef:            g.SessionRef,
			FamilyID:              ax.FamilyID(random()),
			AccessHash:            digest(res.GetAccessToken()),
			RefreshHash:           digest(refreshTok),
			Offline:               offline,
			OfflineSurvivesLogout: h.Tokens.Refresh.OfflineSurvivesLogout,
			TTL:                   ttl,
		})
	} else {
		ok, e = db.Publish(ctx, k, ref, digest(res.GetAccessToken()))
	}
	if e != nil {
		rejectGrant(w, e, "invalid_grant")
		return
	}
	if !ok {
		reject(400, "invalid_grant")
		return
	}
	if refreshTok != "" {
		res.SetExtra("refresh_token", refreshTok)
	}
	p.WriteAccessResponse(ctx, w, ar, res)
}

// Bind the native JOSE adapter to this request and this key generation.
type idSigner struct {
	ctx context.Context
	key ax.SigningKey
}

func (s idSigner) Public() *jose.JSONWebKey {
	return &jose.JSONWebKey{Key: s.key.PublicKey().Public, KeyID: s.key.ID, Algorithm: s.key.Algorithm, Use: "sig"}
}
func (s idSigner) Algs() []jose.SignatureAlgorithm {
	return []jose.SignatureAlgorithm{jose.SignatureAlgorithm(s.key.Algorithm)}
}
func (s idSigner) SignPayload(input []byte, alg jose.SignatureAlgorithm) ([]byte, error) {
	if string(alg) != s.key.Algorithm {
		return nil, ax.ErrInvalid
	}
	return s.key.Sign(s.ctx, input)
}

// Fosite infers the at_hash algorithm from numeric JWS suffixes. EdDSA
// needs SHA-512 for Ed25519. This strategy belongs to a single redemption.
type edStrategy struct {
	*compose.CommonStrategy
	accessHash string
}

func (s *edStrategy) GenerateAccessToken(ctx context.Context, r f.Requester) (string, string, error) {
	token, sig, err := s.CoreStrategy.GenerateAccessToken(ctx, r)
	if err == nil {
		digest := sha512.Sum512([]byte(token))
		s.accessHash = base64.RawURLEncoding.EncodeToString(digest[:len(digest)/2])
	}
	return token, sig, err
}

func (s *edStrategy) GenerateIDToken(ctx context.Context, ttl time.Duration, r f.Requester) (string, error) {
	session, ok := r.GetSession().(openid.Session)
	if !ok || s.accessHash == "" {
		return "", ax.ErrInvalid
	}
	session.IDTokenClaims().AccessTokenHash = s.accessHash
	return s.OpenIDConnectTokenStrategy.GenerateIDToken(ctx, ttl, r)
}
