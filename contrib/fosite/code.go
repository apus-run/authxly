package fosite

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"time"

	ax "github.com/apus-run/authxly"
	f "github.com/ory/fosite"
	"github.com/ory/fosite/compose"
	"github.com/ory/fosite/handler/openid"
	"github.com/ory/fosite/storage"
	"github.com/ory/fosite/token/jwt"
)

type snapshot struct {
	ID                                   string
	Requested                            time.Time
	Form                                 url.Values
	Scopes                               []string
	Subject                              string
	SID                                  string
	AuthTime, AuthRequested, CodeExpires time.Time
}

func pack(r f.Requester) snapshot {
	form := url.Values{}
	for _, k := range []string{"redirect_uri", "nonce", "code_challenge", "code_challenge_method", "response_type", "scope", "client_id"} {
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
	return snapshot{r.GetID(), r.GetRequestedAt(), form, r.GetGrantedScopes(), sess.Subject, sid, sess.Claims.AuthTime, sess.Claims.RequestedAt, sess.GetExpiresAt(f.AuthorizeCode)}
}
func (s snapshot) restore(client f.Client) *f.Request {
	sess := openid.NewDefaultSession()
	sess.Subject = s.Subject
	sess.Claims.Subject = s.Subject
	sess.Claims.AuthTime = s.AuthTime
	sess.Claims.RequestedAt = s.AuthRequested
	if s.SID != "" {
		sess.Claims.Add("sid", s.SID)
	}
	sess.SetExpiresAt(f.AuthorizeCode, s.CodeExpires)
	return &f.Request{ID: s.ID, RequestedAt: s.Requested, Form: s.Form, Client: client, RequestedScope: s.Scopes, GrantedScope: s.Scopes, Session: sess}
}

type record struct {
	Version                    int
	Issuer, Audience, ClientID string
	Code, PKCE, OIDC           snapshot
	Open                       bool
}

func (c Config) protocol(ctx context.Context, clientID, redirectURI string) (f.OAuth2Provider, *storage.MemoryStore) {
	return c.protocolWithKey(ctx, clientID, redirectURI, c.priv)
}

func (c Config) protocolWithKey(ctx context.Context, clientID, redirectURI string, priv *rsa.PrivateKey) (f.OAuth2Provider, *storage.MemoryStore) {
	m := storage.NewMemoryStore()
	addClient := func(v Client) {
		var redirects []string
		if len(v.redirects) > 0 {
			redirects = slices.Clone(v.redirects)
		} else if v.Redirect != "" {
			redirects = []string{v.Redirect}
		}
		if v.ID == clientID && redirectURI != "" && !slices.Contains(redirects, redirectURI) && c.matchClientRedirect(v, redirectURI) {
			redirects = append(redirects, redirectURI)
		}
		m.Clients[v.ID] = &f.DefaultClient{ID: v.ID, Public: v.Public, RedirectURIs: redirects, GrantTypes: []string{"authorization_code"}, ResponseTypes: []string{"code"}, Scopes: slices.Clone(v.Scopes)}
	}
	for _, v := range c.Clients {
		addClient(v)
	}
	if clientID != "" {
		if cl, ok, err := c.resolveClient(ctx, clientID); err == nil && ok {
			addClient(cl)
		}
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
			if m.Clients[entry.ID] == nil {
				addClient(entry)
			}
			return m.Clients[entry.ID], nil
		},
	}
	getter := func(context.Context) (interface{}, error) {
		if priv != nil {
			return priv, nil
		}
		if c.priv != nil {
			return c.priv, nil
		}
		return x509.ParsePKCS1PrivateKey(c.Key)
	}
	st := &compose.CommonStrategy{CoreStrategy: compose.NewOAuth2HMACStrategy(cfg), OpenIDConnectTokenStrategy: compose.NewOpenIDConnectStrategy(getter, cfg), Signer: &jwt.DefaultSigner{GetPrivateKey: getter}}
	return compose.Compose(cfg, m, st, compose.OAuth2AuthorizeExplicitFactory, compose.OpenIDConnectExplicitFactory, compose.OAuth2PKCEFactory), m
}

func (c Config) redeem(w http.ResponseWriter, r *http.Request, db ax.Ledger, h Dependencies, v url.Values) {
	// tokenHandler already checked grant_type. Only client_id is optional.
	fields := 4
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
	ref, b, e := db.Code(ctx, k)
	if e != nil {
		reject(503, "temporarily_unavailable")
		return
	}
	if b == nil {
		reject(400, "invalid_grant")
		return
	}
	var rec record
	if json.Unmarshal(b, &rec) != nil || rec.Version != 1 || rec.Code.Subject == "" || rec.Issuer != c.Issuer || rec.Audience != c.Audience {
		reject(503, "temporarily_unavailable")
		return
	}
	signingPriv := c.priv
	kid := c.kid
	if rec.Open && h.KeySet != nil {
		sk, err := ax.ResolveSigningKey(ctx, h.KeySet)
		if err != nil {
			reject(503, "temporarily_unavailable")
			return
		}
		rsaPriv, ok := sk.Signer.(*rsa.PrivateKey)
		if !ok {
			reject(503, "temporarily_unavailable")
			return
		}
		signingPriv = rsaPriv
		kid = sk.ID
	}
	p, m := c.protocolWithKey(ctx, rec.ClientID, rec.Code.Form.Get("redirect_uri"), signingPriv)
	client := m.Clients[rec.ClientID]
	accepted, acceptErr := c.acceptsCtx(ctx, rec)
	if acceptErr != nil {
		reject(503, "temporarily_unavailable")
		return
	}
	if client == nil || !accepted {
		reject(400, "invalid_grant")
		return
	}
	signature := compose.NewOAuth2HMACStrategy(&f.Config{GlobalSecret: []byte(c.Secret)}).AuthorizeCodeSignature(ctx, code)
	oidcReq := rec.OIDC.restore(client)
	oidcSess := oidcReq.Session.(*openid.DefaultSession)
	oidcSess.IDTokenHeaders().Add("kid", kid)
	if rec.Open && h.ClaimsSource != nil {
		extra, err := h.CustomClaims(ctx, ax.ClaimsRequest{
			Subject:       rec.Code.Subject,
			ClientID:      rec.ClientID,
			Audience:      c.Audience,
			GrantedScopes: rec.Code.Scopes,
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
	if m.CreateAuthorizeCodeSession(ctx, signature, rec.Code.restore(client)) != nil || m.CreatePKCERequestSession(ctx, signature, rec.PKCE.restore(client)) != nil || (rec.Open && m.CreateOpenIDConnectSession(ctx, code, oidcReq) != nil) {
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
	if err := h.Bound(ctx, ref, ax.Access{Subject: rec.Code.Subject, ClientID: rec.ClientID, Audience: c.Audience, Scopes: rec.Code.Scopes}); err != nil {
		if errors.Is(err, ax.ErrDenied) {
			reject(400, "invalid_grant")
			return
		}
		reject(503, "temporarily_unavailable")
		return
	}
	res, e := p.NewAccessResponse(ctx, ar)
	if e != nil || len(m.AccessTokens) != 1 || len(m.RefreshTokens) != 0 || len(m.PKCES) != 0 || len(m.IDSessions) != 0 {
		reject(503, "temporarily_unavailable")
		return
	}
	var ok bool
	if h.Refresh != nil {
		refreshTok := random()
		offline := slices.Contains(rec.Code.Scopes, "offline_access")
		ok, e = db.PublishWithRefresh(ctx, k, ref, digest(res.GetAccessToken()), random(), digest(refreshTok), offline, h.Refresh.OfflineSurvivesLogout, h.Refresh.TTL(offline))
		if e != nil {
			reject(503, "temporarily_unavailable")
			return
		}
		if !ok {
			reject(400, "invalid_grant")
			return
		}
		res.SetExtra("refresh_token", refreshTok)
	} else {
		ok, e = db.Publish(ctx, k, ref, digest(res.GetAccessToken()))
		if e != nil {
			reject(503, "temporarily_unavailable")
			return
		}
		if !ok {
			reject(400, "invalid_grant")
			return
		}
	}
	p.WriteAccessResponse(ctx, w, ar, res)
}

func (c Config) acceptsCtx(ctx context.Context, rec record) (bool, error) {
	cl, ok, err := c.resolveClient(ctx, rec.ClientID)
	if err != nil {
		return false, err
	}
	if !ok || rec.Version != 1 || rec.Code.Subject == "" || !c.matchClientRedirect(cl, rec.Code.Form.Get("redirect_uri")) {
		return false, nil
	}
	for _, scope := range rec.Code.Scopes {
		if !slices.Contains(cl.Scopes, scope) {
			return false, nil
		}
	}
	return true, nil
}
