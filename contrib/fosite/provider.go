package fosite

import (
	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/check"
	"github.com/apus-run/authxly/internal/ssohttp"
	"github.com/apus-run/authxly/internal/tokenhttp"

	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	f "github.com/ory/fosite"
	"github.com/ory/fosite/compose"
	"github.com/ory/fosite/handler/openid"
	"github.com/ory/fosite/storage"
	"github.com/ory/fosite/token/jwt"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

func (c Config) checkBinding(ctx context.Context, db ax.Ledger, h Dependencies, hash string) (ax.Access, error) {
	var a ax.Access
	ref, body, _, offlineSurvives, e := db.InspectAccessToken(ctx, hash)
	if e != nil {
		return a, e
	}
	if body == nil {
		return a, ax.ErrDenied
	}
	var rec record
	if e := json.Unmarshal(body, &rec); e != nil {
		return a, e
	}
	ok, err := c.acceptsCtx(ctx, rec)
	if err != nil {
		return a, err
	}
	if !ok || !rec.Open || rec.Issuer != c.Issuer || rec.Audience != c.Audience {
		return a, ax.ErrDenied
	}
	a = ax.Access{Subject: rec.Code.Subject, ClientID: rec.ClientID, Audience: c.Audience, Scopes: rec.Code.Scopes}
	return a, h.BoundRefresh(ctx, ref, a, offlineSurvives)
}

// One local issuer. The host supplies login and policy, never protocol routes.
type Dependencies = ax.Dependencies
type Consent = ax.Consent

const (
	authorizePath = "/authorize"
	tokenPath     = "/token"
	userInfoPath  = "/userinfo"
)

type methods = ax.Provider
type Provider struct {
	methods
	routes *http.ServeMux
	cfg    Config
	db     ax.Ledger
	keySet ax.KeySet
}

func jwksFromPublicKeys(pubs []ax.PublicKey) jose.JSONWebKeySet {
	set := jose.JSONWebKeySet{Keys: make([]jose.JSONWebKey, 0, len(pubs))}
	for _, pk := range pubs {
		set.Keys = append(set.Keys, jose.JSONWebKey{
			Key:       pk.Public,
			KeyID:     pk.ID,
			Use:       "sig",
			Algorithm: pk.Algorithm,
		})
	}
	return set
}

var _ ax.Provider = (*Provider)(nil)

func endpointRoutes() ax.Routes {
	return ax.Routes{Authorize: authorizePath, Token: tokenPath, UserInfo: userInfoPath}
}

var _ http.Handler = (*Provider)(nil)

func (p *Provider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.routes.ServeHTTP(w, r)
}

// New validates static configuration and returns a single-issuer handler.
func New(c Config, h Dependencies) (*Provider, error) {
	db := ax.Ledger{Store: h.Store, Issuer: c.Issuer}
	issuer, e := url.Parse(c.Issuer)
	if e != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil || c.Issuer != "https://"+issuer.Host {
		return nil, fmt.Errorf("fosite: issuer must be an HTTPS origin")
	}
	switch {
	case c.Audience == "":
		return nil, fmt.Errorf("fosite: missing audience")
	case len(c.Secret) < 32:
		return nil, fmt.Errorf("fosite: secret must contain at least 32 bytes")
	case len(c.Clients) == 0 && h.LookupClient == nil:
		return nil, fmt.Errorf("fosite: missing clients")
	case h.Consent == nil:
		return nil, fmt.Errorf("fosite: missing Consent")
	case h.Device != nil && !ax.ValidRedirectURI(h.Device.VerificationURI, false):
		return nil, fmt.Errorf("fosite: invalid Device VerificationURI")
	case h.Exchange != nil && h.Exchange.Allow == nil:
		return nil, fmt.Errorf("fosite: missing Exchange.Allow")
	case h.JAR != nil && h.JAR.ClientKeys == nil:
		return nil, fmt.Errorf("fosite: missing JAR.ClientKeys")
	}
	if err := check.Host(h.Store, h.Login, h.Status, h.Policy); err != nil {
		return nil, err
	}
	c.lookup = h.LookupClient
	c.authClient = h.AuthenticateClient
	c.Key = slices.Clone(c.Key)
	c.Clients = slices.Clone(c.Clients)
	c.byID = make(map[string]Client, len(c.Clients))
	hasPublic := false
	hasBackChannel := false
	for i, v := range c.Clients {
		if v.ID == "" || len(v.Scopes) == 0 || !ax.ValidRedirectURI(v.Redirect, v.Public) {
			return nil, fmt.Errorf("fosite: invalid Clients[%d] registration", i)
		}
		if v.BackChannelLogoutURI != "" {
			if !ax.ValidRedirectURI(v.BackChannelLogoutURI, false) {
				return nil, fmt.Errorf("fosite: invalid Clients[%d] registration", i)
			}
			hasBackChannel = true
		}
		if v.Public {
			if v.Secret != "" {
				return nil, fmt.Errorf("fosite: invalid Clients[%d] registration", i)
			}
			hasPublic = true
		} else if len(v.Secret) < 32 {
			return nil, fmt.Errorf("fosite: invalid Clients[%d] registration", i)
		}
		if _, dup := c.byID[v.ID]; dup {
			return nil, fmt.Errorf("fosite: invalid Clients[%d] registration", i)
		}
		v.Scopes = slices.Clone(v.Scopes)
		c.Clients[i] = v
		c.byID[v.ID] = v
	}

	keys := jose.JSONWebKeySet{}
	if h.KeySet != nil {
		sk, err := ax.ResolveSigningKey(context.Background(), h.KeySet)
		if err != nil {
			return nil, fmt.Errorf("fosite: invalid KeySet: %w", err)
		}
		if _, ok := sk.Signer.(*rsa.PrivateKey); !ok {
			return nil, fmt.Errorf("fosite: KeySet active signing key must be *rsa.PrivateKey for ory/fosite")
		}
	} else {
		key, err := x509.ParsePKCS1PrivateKey(c.Key)
		if err != nil {
			return nil, err
		}
		if key.N.BitLen() < 2048 {
			return nil, fmt.Errorf("RSA key too short")
		}
		c.priv = key
		active := x509.MarshalPKCS1PublicKey(&key.PublicKey)
		c.kid = digest(string(active))
		ids := map[string]bool{}
		for _, der := range append([][]byte{active}, c.VerificationKeys...) {
			pub, err := x509.ParsePKCS1PublicKey(der)
			kid := digest(string(der))
			if err != nil || pub.N.BitLen() < 2048 || ids[kid] {
				return nil, fmt.Errorf("invalid or duplicate verification key")
			}
			ids[kid] = true
			keys.Keys = append(keys.Keys, jose.JSONWebKey{Key: pub, KeyID: kid, Use: "sig", Algorithm: "RS256"})
		}
	}
	mux := http.NewServeMux()
	jsonout := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		signingAlgs := []string{"RS256"}
		if h.KeySet != nil {
			pubs, err := ax.ResolvePublicKeys(r.Context(), h.KeySet)
			if err != nil {
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(503)
				return
			}
			signingAlgs = ax.SupportedAlgorithms(pubs)
		}
		w.Header().Set("Cache-Control", "public, max-age=300")
		grantTypes := []string{"authorization_code"}
		if h.Refresh != nil {
			grantTypes = append(grantTypes, "refresh_token")
		}
		if h.AllowService != nil {
			grantTypes = append(grantTypes, "client_credentials")
		}
		if h.Device != nil {
			grantTypes = append(grantTypes, ax.GrantTypeDeviceCode)
		}
		if h.Exchange != nil {
			grantTypes = append(grantTypes, ax.GrantTypeTokenExchange)
		}
		tokenAuthMethods := []string{"client_secret_basic"}
		if hasPublic {
			tokenAuthMethods = append(tokenAuthMethods, "none")
		}
		m := map[string]any{
			"issuer":                                         c.Issuer,
			"authorization_endpoint":                         c.Issuer + authorizePath,
			"token_endpoint":                                 c.Issuer + tokenPath,
			"jwks_uri":                                       c.Issuer + "/jwks",
			"userinfo_endpoint":                              c.Issuer + userInfoPath,
			"response_types_supported":                       []string{"code"},
			"subject_types_supported":                        []string{"public"},
			"grant_types_supported":                          grantTypes,
			"token_endpoint_auth_methods_supported":          tokenAuthMethods,
			"code_challenge_methods_supported":               []string{"S256"},
			"id_token_signing_alg_values_supported":          signingAlgs,
			"authorization_response_iss_parameter_supported": true,
		}
		if h.Device != nil {
			m["device_authorization_endpoint"] = c.Issuer + "/device/authorize"
		}
		if h.PAR != nil {
			m["pushed_authorization_request_endpoint"] = c.Issuer + "/par"
			if h.PAR.RequirePAR {
				m["require_pushed_authorization_requests"] = true
			}
		}
		if h.DPoP != nil {
			m["dpop_signing_alg_values_supported"] = []string{ax.AlgES256, ax.AlgEdDSA, ax.AlgRS256}
		}
		if h.JAR != nil {
			m["request_parameter_supported"] = true
			m["request_object_signing_alg_values_supported"] = []string{ax.AlgES256, ax.AlgEdDSA, ax.AlgRS256}
			if h.JAR.RequireJAR {
				m["require_signed_request_object"] = true
			}
		}
		if h.ResourceAuth != nil {
			m["introspection_endpoint"] = c.Issuer + "/introspect"
			m["revocation_endpoint"] = c.Issuer + "/revoke"
			m["introspection_endpoint_auth_methods_supported"] = []string{"client_secret_basic"}
			m["revocation_endpoint_auth_methods_supported"] = slices.Clone(tokenAuthMethods)
		}
		if h.EndSession != nil {
			m["end_session_endpoint"] = c.Issuer + "/logout"
			if hasBackChannel {
				m["backchannel_logout_supported"] = true
				m["backchannel_logout_session_supported"] = true
			}
		}
		jsonout(w, m)
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
		if h.KeySet != nil {
			pubs, err := ax.ResolvePublicKeys(r.Context(), h.KeySet)
			if err != nil {
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(503)
				return
			}
			w.Header().Set("Cache-Control", "public, max-age=300")
			jsonout(w, jwksFromPublicKeys(pubs))
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=300")
		jsonout(w, keys)
	})
	if h.ResourceAuth != nil {
		svc := tokenhttp.Service{Host: h, Issuer: func(*http.Request) string { return c.Issuer },
			Client: func(ctx context.Context, id, secret string) error {
				v, ok, err := c.resolveClient(ctx, id)
				if err != nil {
					return err
				}
				if !ok {
					return ax.ErrDenied
				}
				return c.verifyClientSecret(ctx, v, secret)
			},
			PublicClient: func(ctx context.Context, id string) error {
				v, ok, err := c.resolveClient(ctx, id)
				if err != nil {
					return err
				}
				if !ok || !v.Public {
					return ax.ErrDenied
				}
				return nil
			},
			Resolve: func(raw string) (string, string) { return digest(raw), "" },
			Decode: func(data []byte) (ax.Access, error) {
				var rec record
				if err := json.Unmarshal(data, &rec); err != nil {
					return ax.Access{}, err
				}
				ok, err := c.acceptsCtx(context.Background(), rec)
				if err != nil {
					return ax.Access{}, err
				}
				if !ok || rec.Issuer != c.Issuer || rec.Audience != c.Audience {
					return ax.Access{}, ax.ErrDenied
				}
				return ax.Access{Subject: rec.Code.Subject, ClientID: rec.ClientID, Audience: c.Audience, Scopes: rec.Code.Scopes}, nil
			},
			DecodeService: func(data []byte) (ax.ServiceIdentity, error) {
				var rec serviceRecord
				if err := json.Unmarshal(data, &rec); err != nil {
					return ax.ServiceIdentity{}, err
				}
				if rec.Version != 1 || rec.Issuer != c.Issuer || rec.Audience != c.Audience || rec.ClientID == "" || len(rec.Scopes) == 0 {
					return ax.ServiceIdentity{}, ax.ErrDenied
				}
				cl, ok, err := c.resolveClient(context.Background(), rec.ClientID)
				if err != nil {
					return ax.ServiceIdentity{}, err
				}
				if !ok || cl.Public {
					return ax.ServiceIdentity{}, ax.ErrDenied
				}
				for _, sc := range rec.Scopes {
					if !slices.Contains(cl.Scopes, sc) {
						return ax.ServiceIdentity{}, ax.ErrDenied
					}
				}
				return ax.ServiceIdentity{ClientID: rec.ClientID, Audience: rec.Audience, Scopes: slices.Clone(rec.Scopes)}, nil
			}}
		mux.Handle("/introspect", svc.Handler(false))
		mux.Handle("/revoke", svc.Handler(true))
	}
	if h.EndSession != nil {
		logoutSvc := ssohttp.LogoutService{
			Host:   h,
			Issuer: func(*http.Request) string { return c.Issuer },
			VerifyHint: func(ctx context.Context, raw string) (string, string, bool) {
				if h.KeySet != nil {
					pubs, err := ax.ResolvePublicKeys(ctx, h.KeySet)
					if err != nil {
						return "", "", false
					}
					return verifyIDTokenHint(raw, c.Issuer, jwksFromPublicKeys(pubs))
				}
				return verifyIDTokenHint(raw, c.Issuer, keys)
			},
		}
		mux.Handle("/logout", logoutSvc.Handler())
	}
	if h.Device != nil {
		mux.HandleFunc("POST /device/authorize", func(w http.ResponseWriter, r *http.Request) {
			c.beginDeviceAuth(w, r, db, h)
		})
	}
	if h.PAR != nil {
		mux.HandleFunc("POST /par", func(w http.ResponseWriter, r *http.Request) {
			c.pushAuthRequest(w, r, db, h)
		})
	}
	interaction(mux, db, h, c)
	mux.HandleFunc("POST "+tokenPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		if h.DPoP != nil {
			dpopHeaders := r.Header.Values("DPoP")
			if len(dpopHeaders) > 1 || (len(dpopHeaders) == 0 && h.DPoP.RequireDPoP) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(400)
				_, _ = io.WriteString(w, `{"error":"invalid_dpop_proof"}`)
				return
			}
			if len(dpopHeaders) == 1 {
				if _, err := db.ConsumeDPoP(r.Context(), ax.DPoPVerifyInput{
					Proof:     dpopHeaders[0],
					Method:    r.Method,
					URI:       c.Issuer + tokenPath,
					MaxAge:    h.DPoP.ProofMaxAge(),
					ClockSkew: h.DPoP.Skew(),
				}); err != nil {
					w.Header().Set("Content-Type", "application/json")
					if errors.Is(err, ax.ErrDenied) {
						w.WriteHeader(400)
						_, _ = io.WriteString(w, `{"error":"invalid_dpop_proof"}`)
						return
					}
					w.WriteHeader(503)
					_, _ = io.WriteString(w, `{"error":"temporarily_unavailable"}`)
					return
				}
			}
		}
		mt, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if e != nil || mt != "application/x-www-form-urlencoded" {
			w.WriteHeader(400)
			return
		}
		b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 16384))
		if e != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(400)
			_, _ = io.WriteString(w, `{"error":"invalid_request"}`)
			return
		}
		v, e := url.ParseQuery(string(b))
		if e != nil || r.URL.RawQuery != "" || len(v["grant_type"]) != 1 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(400)
			_, _ = io.WriteString(w, `{"error":"invalid_request"}`)
			return
		}
		switch v.Get("grant_type") {
		case "authorization_code":
			hasClientID := len(v["client_id"]) == 1 && v.Get("client_id") != ""
			if !((len(v) == 4 && !v.Has("client_id")) || (len(v) == 5 && hasClientID)) {
				w.WriteHeader(400)
				return
			}
			for _, k := range []string{"code", "grant_type", "code_verifier", "redirect_uri"} {
				if len(v[k]) != 1 {
					w.WriteHeader(400)
					return
				}
			}
			r.Body = io.NopCloser(strings.NewReader(string(b)))
			c.redeem(w, r, db, h, v.Get("code"))
		case "refresh_token":
			if h.Refresh == nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(400)
				_, _ = io.WriteString(w, `{"error":"unsupported_grant_type"}`)
				return
			}
			c.rotateRefresh(w, r, db, h, v)
		case "client_credentials":
			if h.AllowService == nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(400)
				_, _ = io.WriteString(w, `{"error":"unsupported_grant_type"}`)
				return
			}
			c.issueServiceToken(w, r, db, h, v)
		case ax.GrantTypeDeviceCode:
			if h.Device == nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(400)
				_, _ = io.WriteString(w, `{"error":"unsupported_grant_type"}`)
				return
			}
			c.pollDevice(w, r, db, h, v)
		case ax.GrantTypeTokenExchange:
			if h.Exchange == nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(400)
				_, _ = io.WriteString(w, `{"error":"unsupported_grant_type"}`)
				return
			}
			c.exchangeToken(w, r, db, h, v)
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(400)
			_, _ = io.WriteString(w, `{"error":"unsupported_grant_type"}`)
		}
	})
	mux.HandleFunc("GET "+userInfoPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || token == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="authxly"`)
			w.WriteHeader(401)
			return
		}
		access, err := c.checkBinding(r.Context(), db, h, digest(token))
		if err != nil {
			if errors.Is(err, ax.ErrDenied) {
				w.Header().Set("WWW-Authenticate", `Bearer realm="authxly", error="invalid_token"`)
				w.WriteHeader(401)
				return
			}
			w.WriteHeader(503)
			return
		}
		claims, err := h.UserClaims(r.Context(), access.Subject, access.ClientID, access.Scopes)
		if err != nil {
			w.WriteHeader(503)
			return
		}
		out := map[string]any{"sub": access.Subject}
		if claims.Name != "" {
			out["name"] = claims.Name
		}
		if claims.Email != "" {
			out["email"] = claims.Email
		}
		if claims.EmailVerified != nil {
			out["email_verified"] = *claims.EmailVerified
		}
		if h.ClaimsSource != nil {
			extra, err := h.CustomClaims(r.Context(), ax.ClaimsRequest{
				Subject:       access.Subject,
				ClientID:      access.ClientID,
				Audience:      c.Audience,
				GrantedScopes: access.Scopes,
				Target:        ax.ClaimsTargetUserInfo,
			})
			if err != nil {
				w.WriteHeader(503)
				return
			}
			for ck, cv := range extra {
				if _, exists := out[ck]; !exists {
					out[ck] = cv
				}
			}
		}
		jsonout(w, out)
	})

	p := &Provider{routes: mux, cfg: c, db: db, keySet: h.KeySet}
	p.methods, e = endpointRoutes().Bind(p)
	if e != nil {
		return nil, e
	}
	return p, nil
}

func (c Config) registered(ctx context.Context, q url.Values) bool {
	if q.Get("response_type") != "code" {
		return false
	}
	for k, values := range q {
		switch k {
		case "client_id", "redirect_uri", "scope", "state", "code_challenge", "code_challenge_method", "response_type", "nonce", "prompt", "max_age":
		default:
			return false
		}
		if len(values) != 1 {
			return false
		}
		for _, ch := range values[0] {
			if ch < 0x20 || ch == 0x7f {
				return false
			}
		}
	}
	for _, k := range []string{"client_id", "redirect_uri", "scope", "state", "code_challenge", "code_challenge_method", "response_type"} {
		if len(q[k]) != 1 || q.Get(k) == "" {
			return false
		}
	}
	client, found, err := c.resolveClient(ctx, q.Get("client_id"))
	if err != nil || !found || !c.matchClientRedirect(client, q.Get("redirect_uri")) || q.Get("code_challenge_method") != "S256" {
		return false
	}
	scopes := strings.Split(q.Get("scope"), " ")
	seen := map[string]bool{}
	for _, sc := range scopes {
		if seen[sc] || !slices.Contains(client.Scopes, sc) {
			return false
		}
		seen[sc] = true
	}
	if seen["openid"] {
		return q.Get("nonce") != ""
	}
	return !q.Has("nonce") && !seen["profile"] && !seen["email"]
}

// Client is a registered OAuth 2.0 / OIDC client.
// Confidential clients (Public == false) require a Secret of at least 32 bytes
// and an exact HTTPS redirect URI. Public clients (Public == true) must leave
// Secret empty and follow RFC 8252 / RFC 9700 redirect URI rules.
type Client struct {
	ID, Redirect, Secret string
	Public               bool
	BackChannelLogoutURI string
	Scopes               []string
	redirects            []string
}

// Config uses a fixed HTTPS issuer, a protocol secret of at least 32 bytes,
// and a PKCS#1 DER RSA signing key. Keep configuration out of logs.
type Config struct {
	Issuer, Secret, Audience string
	Key                      []byte
	VerificationKeys         [][]byte // Additional PKCS#1 DER public keys for overlap.
	kid                      string
	priv                     *rsa.PrivateKey
	byID                     map[string]Client
	lookup                   ax.LookupClient
	authClient               ax.ClientAuthenticator
	Clients                  []Client
}

func (c Config) client(id string) (Client, bool) {
	if c.byID != nil {
		v, ok := c.byID[id]
		return v, ok
	}
	for _, v := range c.Clients {
		if v.ID == id {
			return v, true
		}
	}
	return Client{}, false
}

func (c Config) resolveClient(ctx context.Context, id string) (Client, bool, error) {
	if c.lookup != nil {
		v, found, err := c.lookup(ctx, id)
		if err != nil {
			return Client{}, false, err
		}
		if found {
			if !v.Enabled || len(v.RedirectURIs) == 0 || len(v.Scopes) == 0 || !slices.Contains(v.Audiences, c.Audience) {
				return Client{}, false, nil
			}
			return Client{
				ID:                   v.ID,
				Redirect:             v.RedirectURIs[0],
				Public:               v.Public,
				BackChannelLogoutURI: v.BackChannelLogoutURI,
				Scopes:               slices.Clone(v.Scopes),
				redirects:            slices.Clone(v.RedirectURIs),
			}, true, nil
		}
	}
	cl, ok := c.client(id)
	return cl, ok, nil
}

func (c Config) matchClientRedirect(cl Client, requested string) bool {
	if len(cl.redirects) > 0 {
		for _, u := range cl.redirects {
			if ax.MatchRedirectURI(u, requested, cl.Public) {
				return true
			}
		}
		return false
	}
	return ax.MatchRedirectURI(cl.Redirect, requested, cl.Public)
}

func (c Config) verifyClientSecret(ctx context.Context, cl Client, secret string) error {
	if cl.Public {
		return ax.ErrDenied
	}
	if c.authClient != nil {
		return c.authClient(ctx, cl.ID, secret)
	}
	if subtle.ConstantTimeCompare([]byte(cl.Secret), []byte(secret)) != 1 {
		return ax.ErrDenied
	}
	return nil
}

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

type serviceRecord struct {
	Version                    int
	Issuer, Audience, ClientID string
	Scopes                     []string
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
	cfg := &f.Config{GlobalSecret: []byte(c.Secret), IDTokenIssuer: c.Issuer, EnforcePKCE: true, AuthorizeCodeLifespan: time.Minute, AccessTokenLifespan: 10 * time.Minute, IDTokenLifespan: 5 * time.Minute, ClientAuthenticationStrategy: func(reqCtx context.Context, r *http.Request, v url.Values) (f.Client, error) {
		if v.Has("client_secret") {
			return nil, f.ErrInvalidClient
		}
		authHeaders := r.Header.Values("Authorization")
		if len(authHeaders) == 0 {
			if len(v["client_id"]) != 1 || v.Get("client_id") == "" {
				return nil, f.ErrInvalidClient
			}
			id := v.Get("client_id")
			entry, found, err := c.resolveClient(reqCtx, id)
			if err != nil {
				return nil, f.ErrServerError.WithWrap(err)
			}
			if !found || !entry.Public {
				return nil, f.ErrInvalidClient
			}
			if m.Clients[id] == nil {
				addClient(entry)
			}
			return m.Clients[id], nil
		}
		if len(authHeaders) != 1 || v.Has("client_id") {
			return nil, f.ErrInvalidClient
		}
		id, s, ok := r.BasicAuth()
		if !ok {
			return nil, f.ErrInvalidClient
		}
		id, e1 := url.QueryUnescape(id)
		s, e2 := url.QueryUnescape(s)
		if e1 != nil || e2 != nil {
			return nil, f.ErrInvalidClient
		}
		entry, found, err := c.resolveClient(reqCtx, id)
		if err != nil {
			return nil, f.ErrServerError.WithWrap(err)
		}
		if !found {
			return nil, f.ErrInvalidClient
		}
		if err := c.verifyClientSecret(reqCtx, entry, s); err != nil {
			if errors.Is(err, ax.ErrDenied) {
				return nil, f.ErrInvalidClient
			}
			return nil, f.ErrServerError.WithWrap(err)
		}
		if m.Clients[id] == nil {
			addClient(entry)
		}
		return m.Clients[id], nil
	}}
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

// isNativePublicClient returns true for RFC 8252 native public clients (non-HTTPS
// loopback or private-use URI scheme). Per RFC 8252 §8.6, native public clients
// must never silently bypass interactive user consent.
func (c Config) isNativePublicClient(ctx context.Context, clientID string) bool {
	cl, ok, err := c.resolveClient(ctx, clientID)
	if err != nil || !ok || !cl.Public {
		return false
	}
	if len(cl.redirects) > 0 {
		for _, u := range cl.redirects {
			if !strings.HasPrefix(u, "https://") {
				return true
			}
		}
		return false
	}
	return !strings.HasPrefix(cl.Redirect, "https://")
}

func (c Config) hasRememberedConsent(ctx context.Context, db ax.Ledger, h Dependencies, subject, clientID string, scopes []string) (bool, error) {
	if h.Consents == nil || c.isNativePublicClient(ctx, clientID) {
		return false, nil
	}
	key, ok, err := db.ConsentKeyFor(ctx, subject, clientID, c.Audience)
	if err != nil || !ok {
		return false, err
	}
	rc, found, err := h.Consents.Find(ctx, key)
	if err != nil || !found {
		return false, err
	}
	now := time.Now()
	if db.Now != nil {
		now = db.Now()
	}
	return rc.Covers(scopes, now), nil
}

func (c Config) saveRememberedConsent(ctx context.Context, db ax.Ledger, h Dependencies, subject, clientID string, approved []string) {
	if h.Consents == nil || len(approved) == 0 || c.isNativePublicClient(ctx, clientID) {
		return
	}
	key, ok, err := db.ConsentKeyFor(ctx, subject, clientID, c.Audience)
	if err != nil || !ok {
		return
	}
	now := time.Now()
	if db.Now != nil {
		now = db.Now()
	}
	merged := slices.Clone(approved)
	if prev, found, err := h.Consents.Find(ctx, key); err == nil && found && (prev.ExpiresAt.IsZero() || now.Before(prev.ExpiresAt)) {
		for _, sc := range prev.Scopes {
			if !slices.Contains(merged, sc) {
				merged = append(merged, sc)
			}
		}
	}
	_ = h.Consents.Save(ctx, key, ax.RememberedConsent{
		Scopes:    merged,
		ExpiresAt: now.Add(h.ConsentDuration()),
	})
}

func (c Config) authorize(db ax.Ledger, h Dependencies, w http.ResponseWriter, r *http.Request, pending, loginID, browser string, remember bool, at time.Time, id ax.Identity) {
	ctx := r.Context()
	q := r.URL.Query()
	if !c.registered(ctx, q) {
		http.Error(w, "bad request", 400)
		return
	}
	p, m := c.protocol(ctx, q.Get("client_id"), q.Get("redirect_uri"))
	ar, err := p.NewAuthorizeRequest(ctx, r)
	if err != nil {
		http.Error(w, "request rejected", 400)
		return
	}
	access := ax.Access{Subject: id.Subject, ClientID: ar.GetClient().GetID(), Audience: c.Audience, Scopes: slices.Clone(ar.GetRequestedScopes())}
	if err := h.Bound(ctx, id.SessionRef, access); err != nil {
		if errors.Is(err, ax.ErrDenied) {
			w.WriteHeader(403)
			return
		}
		w.WriteHeader(503)
		return
	}
	// The approve endpoint binds a single consent to this server-side request.
	for _, s := range ar.GetRequestedScopes() {
		ar.GrantScope(s)
	}
	session := openid.NewDefaultSession()
	session.Subject = id.Subject
	session.Claims.Subject = id.Subject
	session.Claims.AuthTime = id.AuthTime
	session.Claims.RequestedAt = at
	if ar.GetGrantedScopes().Has("openid") {
		if sid := ax.SessionID(c.Issuer, ar.GetClient().GetID(), id.SessionRef); sid != "" {
			session.Claims.Add("sid", sid)
		}
	}
	resp, err := p.NewAuthorizeResponse(ctx, ar, session)
	if err != nil {
		w.WriteHeader(503)
		return
	}
	code := resp.GetCode()
	if len(m.AuthorizeCodes) != 1 || len(m.PKCES) != 1 {
		w.WriteHeader(500)
		return
	}
	rec := record{Version: 1, Issuer: c.Issuer, Audience: c.Audience, ClientID: ar.GetClient().GetID()}
	for _, a := range m.AuthorizeCodes {
		rec.Code = pack(a.Requester)
	}
	for _, a := range m.PKCES {
		rec.PKCE = pack(a)
	}
	if a := m.IDSessions[code]; a != nil {
		rec.Open = true
		rec.OIDC = pack(a)
	}
	if rec.Code.ID == "" || rec.PKCE.ID != rec.Code.ID || rec.Open != ar.GetGrantedScopes().Has("openid") || (rec.Open && rec.OIDC.ID != rec.Code.ID) {
		w.WriteHeader(500)
		return
	}
	b, err := json.Marshal(rec)
	if err != nil {
		w.WriteHeader(503)
		return
	}
	var ok bool
	var e error
	switch {
	case pending != "":
		ok, e = db.Approve(ctx, digest(code), id.SessionRef, b, pending)
	case loginID != "":
		ok, e = db.ApproveSilentFromLogin(ctx, loginID, browser, digest(code), id.SessionRef, b, access, q.Get("redirect_uri"))
	default:
		ok, e = db.ApproveSilent(ctx, digest(code), id.SessionRef, b, access, q.Get("redirect_uri"))
	}
	if e != nil {
		w.WriteHeader(503)
		return
	}
	if !ok {
		w.WriteHeader(403)
		return
	}
	if pending != "" && remember && h.Consents != nil {
		c.saveRememberedConsent(ctx, db, h, id.Subject, rec.ClientID, rec.Code.Scopes)
	}
	h.NotifyGrantIssued(ctx, digest(code), ax.Access{Subject: id.Subject, ClientID: rec.ClientID, Audience: c.Audience, Scopes: slices.Clone(rec.Code.Scopes)})
	resp.AddParameter("iss", c.Issuer)
	p.WriteAuthorizeResponse(ctx, w, ar, resp)
}
func proof(c Config, id ax.Identity, csrf string) string {
	raw, _ := json.Marshal([]string{c.Issuer, c.Audience, id.Subject, id.SessionRef, csrf})
	return digest(string(raw))
}

func browserProof(c Config, id ax.Identity, csrf, browserHash string) string {
	raw, _ := json.Marshal([]string{c.Issuer, c.Audience, id.Subject, id.SessionRef, csrf, browserHash})
	return digest(string(raw))
}

func verifyIDTokenHint(raw, issuer string, keys jose.JSONWebKeySet) (string, string, bool) {
	sig, err := jose.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256, jose.ES256, jose.EdDSA})
	if err != nil || len(sig.Signatures) != 1 {
		return "", "", false
	}
	kid := sig.Signatures[0].Header.KeyID
	alg := sig.Signatures[0].Header.Algorithm
	var payload []byte
	for _, k := range keys.Keys {
		if kid != "" && k.KeyID != kid {
			continue
		}
		if k.Algorithm != "" && alg != k.Algorithm {
			continue
		}
		if b, err := sig.Verify(k.Key); err == nil {
			payload = b
			break
		}
	}
	if payload == nil {
		return "", "", false
	}
	var claims struct {
		Iss string `json:"iss"`
		Sub string `json:"sub"`
		Aud any    `json:"aud"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims.Iss != issuer || claims.Sub == "" {
		return "", "", false
	}
	switch v := claims.Aud.(type) {
	case string:
		if v != "" {
			return v, claims.Sub, true
		}
	case []any:
		if len(v) == 1 {
			if s, ok := v[0].(string); ok && s != "" {
				return s, claims.Sub, true
			}
		}
	}
	return "", "", false
}

func interaction(mux *http.ServeMux, db ax.Ledger, h Dependencies, c Config) {
	mux.HandleFunc("GET "+authorizePath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if len(r.URL.RawQuery) > 8192 {
			w.WriteHeader(http.StatusRequestURITooLong)
			return
		}
		q, parseErr := url.ParseQuery(r.URL.RawQuery)
		if parseErr != nil {
			w.WriteHeader(400)
			return
		}
		if q.Has("request_uri") {
			if h.PAR == nil || len(q) != 2 || len(q["client_id"]) != 1 || len(q["request_uri"]) != 1 {
				w.WriteHeader(400)
				return
			}
			reqURI := q.Get("request_uri")
			clientID := q.Get("client_id")
			if clientID == "" || !strings.HasPrefix(reqURI, ax.PARRequestURIPrefix) {
				w.WriteHeader(400)
				return
			}
			rawQuery, ok, err := db.ConsumeAuthRequest(r.Context(), digest(reqURI), clientID)
			if err != nil {
				w.WriteHeader(503)
				return
			}
			if !ok {
				w.WriteHeader(400)
				return
			}
			q, parseErr = url.ParseQuery(rawQuery)
			if parseErr != nil {
				w.WriteHeader(400)
				return
			}
			r = r.Clone(r.Context())
			r.URL.RawQuery = rawQuery
		} else if h.PAR != nil && h.PAR.RequirePAR {
			w.WriteHeader(400)
			return
		} else if q.Has("request") {
			if h.JAR == nil || len(q["client_id"]) != 1 || len(q["request"]) != 1 {
				w.WriteHeader(400)
				return
			}
			for k, vals := range q {
				if len(vals) != 1 || (k != "client_id" && k != "request" && k != "response_type") {
					w.WriteHeader(400)
					return
				}
			}
			clientID := q.Get("client_id")
			clientKeys, err := h.JAR.ClientKeys(r.Context(), clientID)
			if err != nil {
				w.WriteHeader(503)
				return
			}
			verified, err := ax.VerifyRequestObject(ax.JARVerifyInput{
				RequestObject: q.Get("request"),
				ClientID:      clientID,
				Issuer:        c.Issuer,
				Keys:          clientKeys,
				MaxLifetime:   h.JAR.LifetimeLimit(),
				ClockSkew:     h.JAR.Skew(),
			})
			if err != nil {
				w.WriteHeader(400)
				return
			}
			q = verified
			r = r.Clone(r.Context())
			r.URL.RawQuery = q.Encode()
		} else if h.JAR != nil && h.JAR.RequireJAR {
			w.WriteHeader(400)
			return
		}
		if !c.registered(r.Context(), q) {
			w.WriteHeader(400)
			return
		}
		force, promptConsent, none, pErr := ssohttp.ParsePrompt(q.Get("prompt"))
		maxAge, mErr := ssohttp.ParseMaxAge(q.Get("max_age"))
		if pErr != nil || mErr != nil {
			ssohttp.RedirectError(w, r, q.Get("redirect_uri"), "invalid_request", q.Get("state"), c.Issuer)
			return
		}
		p, _ := c.protocol(r.Context(), q.Get("client_id"), q.Get("redirect_uri"))
		ar, err := p.NewAuthorizeRequest(r.Context(), r)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		browserHash := ssohttp.EnsureBrowserCookie(w, r)
		id, err := h.Login.Current(r)
		authenticated := err == nil && id.SatisfiesAuth("", force, maxAge, time.Now())

		if none {
			if !authenticated {
				ssohttp.RedirectError(w, r, q.Get("redirect_uri"), "login_required", q.Get("state"), c.Issuer)
				return
			}
			if err := h.Bound(r.Context(), id.SessionRef, ax.Access{Subject: id.Subject, ClientID: ar.GetClient().GetID(), Audience: c.Audience, Scopes: ar.GetRequestedScopes()}); err != nil {
				if errors.Is(err, ax.ErrDenied) {
					ssohttp.RedirectError(w, r, q.Get("redirect_uri"), "access_denied", q.Get("state"), c.Issuer)
					return
				}
				ssohttp.RedirectError(w, r, q.Get("redirect_uri"), "temporarily_unavailable", q.Get("state"), c.Issuer)
				return
			}
			remembered, err := c.hasRememberedConsent(r.Context(), db, h, id.Subject, ar.GetClient().GetID(), ar.GetRequestedScopes())
			if err != nil {
				ssohttp.RedirectError(w, r, q.Get("redirect_uri"), "temporarily_unavailable", q.Get("state"), c.Issuer)
				return
			}
			if remembered {
				c.authorize(db, h, w, r, "", "", "", false, ar.GetRequestedAt(), id)
				return
			}
			ssohttp.RedirectError(w, r, q.Get("redirect_uri"), "consent_required", q.Get("state"), c.Issuer)
			return
		}

		if !authenticated {
			if h.BeginLogin == nil {
				w.WriteHeader(401)
				return
			}
			handle := random()
			needForce := force || (maxAge != nil && *maxAge == 0)
			if err := db.BeginLogin(r.Context(), digest(handle), browserHash, q.Get("client_id"), q.Encode(), needForce, maxAge, ar.GetRequestedAt()); err != nil {
				w.WriteHeader(503)
				return
			}
			h.BeginLogin(w, r, ax.LoginRequest{InteractionID: handle, ClientID: q.Get("client_id"), Force: needForce, MaxAge: maxAge})
			return
		}

		if err := h.Bound(r.Context(), id.SessionRef, ax.Access{Subject: id.Subject, ClientID: ar.GetClient().GetID(), Audience: c.Audience, Scopes: ar.GetRequestedScopes()}); err != nil {
			if errors.Is(err, ax.ErrDenied) {
				ssohttp.RedirectError(w, r, q.Get("redirect_uri"), "access_denied", q.Get("state"), c.Issuer)
				return
			}
			ssohttp.RedirectError(w, r, q.Get("redirect_uri"), "temporarily_unavailable", q.Get("state"), c.Issuer)
			return
		}
		if !promptConsent && h.Consents != nil {
			remembered, err := c.hasRememberedConsent(r.Context(), db, h, id.Subject, ar.GetClient().GetID(), ar.GetRequestedScopes())
			if err != nil {
				ssohttp.RedirectError(w, r, q.Get("redirect_uri"), "temporarily_unavailable", q.Get("state"), c.Issuer)
				return
			}
			if remembered {
				c.authorize(db, h, w, r, "", "", "", false, ar.GetRequestedAt(), id)
				return
			}
		}
		handle, csrf := random(), random()
		err = db.BeginAccess(r.Context(), digest(handle), id.SessionRef, browserProof(c, id, csrf, browserHash), q.Encode(), ar.GetRequestedAt(), ax.Access{Subject: id.Subject, ClientID: q.Get("client_id"), Audience: c.Audience, Scopes: ar.GetRequestedScopes()}, q.Get("redirect_uri"))
		if errors.Is(err, ax.ErrDenied) {
			w.WriteHeader(403)
			return
		}
		if err != nil {
			w.WriteHeader(503)
			return
		}
		h.Consent(w, r, Consent{ID: handle, CSRF: csrf, ClientID: ar.GetClient().GetID(), Subject: id.Subject, Scopes: slices.Clone(ar.GetRequestedScopes())})
	})
	mux.HandleFunc("GET "+authorizePath+"/resume", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		q, parseErr := url.ParseQuery(r.URL.RawQuery)
		if parseErr != nil || len(q) != 1 || len(q["id"]) != 1 || q.Get("id") == "" {
			w.WriteHeader(400)
			return
		}
		browserHash, ok := ssohttp.ReadBrowserCookie(r)
		if !ok {
			w.WriteHeader(403)
			return
		}
		handle := q.Get("id")
		st, found, err := db.PeekLogin(r.Context(), digest(handle), browserHash)
		if err != nil {
			w.WriteHeader(503)
			return
		}
		if !found {
			w.WriteHeader(403)
			return
		}
		id, err := h.Login.Current(r)
		if err != nil || !id.SatisfiesAuth(handle, st.Force, st.MaxAge, time.Now()) {
			w.WriteHeader(401)
			return
		}
		rebuilt, err := http.NewRequestWithContext(r.Context(), "GET", c.Issuer+authorizePath+"?"+st.Query, nil)
		if err != nil {
			w.WriteHeader(500)
			return
		}
		origQ := rebuilt.URL.Query()
		if !c.registered(r.Context(), origQ) {
			w.WriteHeader(403)
			return
		}
		p, _ := c.protocol(r.Context(), origQ.Get("client_id"), origQ.Get("redirect_uri"))
		ar, err := p.NewAuthorizeRequest(r.Context(), rebuilt)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		access := ax.Access{Subject: id.Subject, ClientID: ar.GetClient().GetID(), Audience: c.Audience, Scopes: ar.GetRequestedScopes()}
		if err := h.Bound(r.Context(), id.SessionRef, access); err != nil {
			if errors.Is(err, ax.ErrDenied) {
				ssohttp.RedirectError(w, r, origQ.Get("redirect_uri"), "access_denied", origQ.Get("state"), c.Issuer)
				return
			}
			ssohttp.RedirectError(w, r, origQ.Get("redirect_uri"), "temporarily_unavailable", origQ.Get("state"), c.Issuer)
			return
		}
		_, promptConsent, _, _ := ssohttp.ParsePrompt(origQ.Get("prompt"))
		if !promptConsent && h.Consents != nil {
			remembered, err := c.hasRememberedConsent(r.Context(), db, h, id.Subject, ar.GetClient().GetID(), ar.GetRequestedScopes())
			if err != nil {
				ssohttp.RedirectError(w, r, origQ.Get("redirect_uri"), "temporarily_unavailable", origQ.Get("state"), c.Issuer)
				return
			}
			if remembered {
				c.authorize(db, h, w, rebuilt, "", digest(handle), browserHash, false, st.At, id)
				return
			}
		}
		consentHandle, csrf := random(), random()
		err = db.CompleteLogin(r.Context(), digest(handle), browserHash, digest(consentHandle), id.SessionRef, browserProof(c, id, csrf, browserHash), st.Query, st.At, access, origQ.Get("redirect_uri"))
		if errors.Is(err, ax.ErrDenied) {
			w.WriteHeader(403)
			return
		}
		if err != nil {
			w.WriteHeader(503)
			return
		}
		h.Consent(w, r, Consent{ID: consentHandle, CSRF: csrf, ClientID: ar.GetClient().GetID(), Subject: id.Subject, Scopes: slices.Clone(ar.GetRequestedScopes())})
	})
	mux.HandleFunc("POST /approve", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		id, err := h.Login.Current(r)
		if err != nil || id.AuthTime.IsZero() || r.Header.Get("Origin") != c.Issuer {
			w.WriteHeader(403)
			return
		}
		browserHash, ok := ssohttp.ReadBrowserCookie(r)
		if !ok {
			w.WriteHeader(403)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16384)
		if err := r.ParseForm(); err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				w.WriteHeader(413)
				return
			}
			w.WriteHeader(400)
			return
		}
		if len(r.PostForm["id"]) != 1 || len(r.PostForm["csrf"]) != 1 || r.URL.RawQuery != "" {
			w.WriteHeader(400)
			return
		}
		isDeny := false
		hasOfflineConsent := false
		remember := h.Consents != nil
		for k, vals := range r.PostForm {
			if len(vals) != 1 {
				w.WriteHeader(400)
				return
			}
			switch k {
			case "id", "csrf":
			case "decision":
				if vals[0] != "deny" {
					w.WriteHeader(400)
					return
				}
				isDeny = true
			case "offline_access":
				if vals[0] != "approve" {
					w.WriteHeader(400)
					return
				}
				hasOfflineConsent = true
			case "remember":
				if h.Consents == nil || (vals[0] != "true" && vals[0] != "false") {
					w.WriteHeader(400)
					return
				}
				remember = vals[0] == "true"
			default:
				w.WriteHeader(400)
				return
			}
		}
		if isDeny && (hasOfflineConsent || r.PostForm.Has("remember")) {
			w.WriteHeader(400)
			return
		}
		pf := browserProof(c, id, r.PostForm.Get("csrf"), browserHash)
		query, at, err := db.Pending(r.Context(), digest(r.PostForm.Get("id")), id.SessionRef, pf)
		if err != nil {
			w.WriteHeader(503)
			return
		}
		if query == "" {
			w.WriteHeader(403)
			return
		}
		rebuilt, err := http.NewRequestWithContext(r.Context(), "GET", c.Issuer+"/authorize?"+query, nil)
		if err != nil {
			w.WriteHeader(500)
			return
		}

		if isDeny {
			q := rebuilt.URL.Query()
			if !c.registered(r.Context(), q) {
				w.WriteHeader(403)
				return
			}
			dest, e := db.Deny(r.Context(), digest(r.PostForm.Get("id")), id.SessionRef, pf, q.Get("redirect_uri"), q.Get("state"))
			if e != nil {
				if errors.Is(e, ax.ErrDenied) {
					w.WriteHeader(403)
					return
				}
				w.WriteHeader(503)
				return
			}
			http.Redirect(w, r, dest, 303)
			return
		}
		reqScopes := strings.Split(rebuilt.URL.Query().Get("scope"), " ")
		wantsOffline := slices.Contains(reqScopes, "offline_access")
		if wantsOffline && (h.Refresh == nil || !hasOfflineConsent) {
			w.WriteHeader(400)
			return
		}
		if !wantsOffline && hasOfflineConsent {
			w.WriteHeader(400)
			return
		}
		c.authorize(db, h, w, rebuilt, digest(r.PostForm.Get("id")), "", "", remember, at, id)
	})
}

func digest(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
func random() string         { var b [32]byte; rand.Read(b[:]); return hex.EncodeToString(b[:]) }
func (c Config) redeem(w http.ResponseWriter, r *http.Request, db ax.Ledger, h Dependencies, code string) {
	ctx := r.Context()
	k := digest(code)
	reject := func(status int, errCode string) {
		w.Header().Set("Content-Type", "application/json")
		if status == 401 {
			w.Header().Set("WWW-Authenticate", `Basic realm="authxly"`)
		}
		w.WriteHeader(status)
		io.WriteString(w, `{"error":"`+errCode+`"}`)
	}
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

func (c Config) issueServiceToken(w http.ResponseWriter, r *http.Request, db ax.Ledger, h Dependencies, v url.Values) {
	reject := func(status int, errCode string) {
		w.Header().Set("Content-Type", "application/json")
		if status == 401 {
			w.Header().Set("WWW-Authenticate", `Basic realm="authxly"`)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"error":"`+errCode+`"}`)
	}
	if len(r.Header.Values("Authorization")) != 1 || v.Has("client_secret") {
		reject(401, "invalid_client")
		return
	}
	id, secret, ok := r.BasicAuth()
	if !ok {
		reject(401, "invalid_client")
		return
	}
	id, e1 := url.QueryUnescape(id)
	secret, e2 := url.QueryUnescape(secret)
	if e1 != nil || e2 != nil {
		reject(401, "invalid_client")
		return
	}
	entry, found, err := c.resolveClient(r.Context(), id)
	if err != nil {
		reject(503, "temporarily_unavailable")
		return
	}
	if !found {
		reject(401, "invalid_client")
		return
	}
	if err := c.verifyClientSecret(r.Context(), entry, secret); err != nil {
		if errors.Is(err, ax.ErrDenied) {
			reject(401, "invalid_client")
			return
		}
		reject(503, "temporarily_unavailable")
		return
	}
	for k, vals := range v {
		if len(vals) != 1 || (k != "grant_type" && k != "scope") {
			reject(400, "invalid_request")
			return
		}
	}
	rawScope := v.Get("scope")
	if rawScope == "" {
		reject(400, "invalid_scope")
		return
	}
	scopes := strings.Split(rawScope, " ")
	seen := make(map[string]bool, len(scopes))
	for _, sc := range scopes {
		if sc == "" || seen[sc] || !slices.Contains(entry.Scopes, sc) {
			reject(400, "invalid_scope")
			return
		}
		switch sc {
		case "openid", "profile", "email":
			reject(400, "invalid_scope")
			return
		}
		seen[sc] = true
	}
	svc := ax.ServiceIdentity{ClientID: entry.ID, Audience: c.Audience, Scopes: scopes}
	if err := h.AllowMachine(r.Context(), svc); err != nil {
		if errors.Is(err, ax.ErrDenied) {
			reject(400, "access_denied")
			return
		}
		reject(503, "temporarily_unavailable")
		return
	}
	rec := serviceRecord{
		Version:  1,
		Issuer:   c.Issuer,
		Audience: c.Audience,
		ClientID: entry.ID,
		Scopes:   scopes,
	}
	body, err := json.Marshal(rec)
	if err != nil {
		reject(503, "temporarily_unavailable")
		return
	}
	const ttl = 10 * time.Minute
	tok := random()
	issued, err := db.PublishService(r.Context(), digest(tok), entry.ID, c.Audience, body, ttl)
	if err != nil {
		if errors.Is(err, ax.ErrDenied) {
			reject(400, "invalid_grant")
			return
		}
		reject(503, "temporarily_unavailable")
		return
	}
	if !issued {
		reject(400, "invalid_grant")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": tok,
		"token_type":   "Bearer",
		"expires_in":   int64(ttl / time.Second),
		"scope":        strings.Join(scopes, " "),
	})
}

func (c Config) rotateRefresh(w http.ResponseWriter, r *http.Request, db ax.Ledger, h Dependencies, v url.Values) {
	reject := func(status int, errCode string) {
		w.Header().Set("Content-Type", "application/json")
		if status == 401 {
			w.Header().Set("WWW-Authenticate", `Basic realm="authxly"`)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"error":"`+errCode+`"}`)
	}
	if v.Has("client_secret") {
		reject(401, "invalid_client")
		return
	}
	var entry Client
	authHeaders := r.Header.Values("Authorization")
	if len(authHeaders) == 0 {
		if len(v["client_id"]) != 1 || v.Get("client_id") == "" {
			reject(401, "invalid_client")
			return
		}
		e, found, err := c.resolveClient(r.Context(), v.Get("client_id"))
		if err != nil {
			reject(503, "temporarily_unavailable")
			return
		}
		if !found || !e.Public {
			reject(401, "invalid_client")
			return
		}
		entry = e
	} else {
		if len(authHeaders) != 1 || v.Has("client_id") {
			reject(401, "invalid_client")
			return
		}
		id, secret, ok := r.BasicAuth()
		if !ok {
			reject(401, "invalid_client")
			return
		}
		id, e1 := url.QueryUnescape(id)
		secret, e2 := url.QueryUnescape(secret)
		if e1 != nil || e2 != nil {
			reject(401, "invalid_client")
			return
		}
		e, found, err := c.resolveClient(r.Context(), id)
		if err != nil {
			reject(503, "temporarily_unavailable")
			return
		}
		if !found {
			reject(401, "invalid_client")
			return
		}
		if err := c.verifyClientSecret(r.Context(), e, secret); err != nil {
			if errors.Is(err, ax.ErrDenied) {
				reject(401, "invalid_client")
				return
			}
			reject(503, "temporarily_unavailable")
			return
		}
		entry = e
	}
	for k, vals := range v {
		if len(vals) != 1 || (k != "grant_type" && k != "refresh_token" && k != "scope" && (!entry.Public || k != "client_id")) {
			reject(400, "invalid_request")
			return
		}
	}
	rawRefresh := v.Get("refresh_token")
	if rawRefresh == "" {
		reject(400, "invalid_request")
		return
	}
	oldHash := digest(rawRefresh)
	rg, reused, foundToken, err := db.PeekRefresh(r.Context(), oldHash)
	if err != nil {
		reject(503, "temporarily_unavailable")
		return
	}
	if !foundToken {
		reject(400, "invalid_grant")
		return
	}
	var rec record
	if json.Unmarshal(rg.Payload, &rec) != nil {
		reject(400, "invalid_grant")
		return
	}
	accepted, acceptErr := c.acceptsCtx(r.Context(), rec)
	if acceptErr != nil {
		reject(503, "temporarily_unavailable")
		return
	}
	if !accepted || rec.Issuer != c.Issuer || rec.Audience != c.Audience || rec.ClientID != entry.ID {
		reject(400, "invalid_grant")
		return
	}
	owns := func(b []byte) bool {
		var cand record
		return json.Unmarshal(b, &cand) == nil && cand.Issuer == c.Issuer && cand.Audience == c.Audience && cand.ClientID == entry.ID
	}
	if reused {
		_, _, err := db.RotateRefresh(r.Context(), oldHash, random(), random(), h.Refresh.TTL(rg.Offline), owns)
		if err != nil {
			reject(503, "temporarily_unavailable")
			return
		}
		reject(400, "invalid_grant")
		return
	}
	scopes := slices.Clone(rec.Code.Scopes)
	if rawScope := v.Get("scope"); rawScope != "" {
		reqScopes := strings.Split(rawScope, " ")
		seen := make(map[string]bool, len(reqScopes))
		for _, sc := range reqScopes {
			if sc == "" || seen[sc] || !slices.Contains(rec.Code.Scopes, sc) {
				reject(400, "invalid_scope")
				return
			}
			seen[sc] = true
		}
		scopes = reqScopes
	}
	access := ax.Access{Subject: rec.Code.Subject, ClientID: rec.ClientID, Audience: c.Audience, Scopes: scopes}
	if err := h.BoundRefresh(r.Context(), rg.SessionRef, access, rg.Offline); err != nil {
		if errors.Is(err, ax.ErrDenied) {
			reject(400, "invalid_grant")
			return
		}
		reject(503, "temporarily_unavailable")
		return
	}
	newRefresh := random()
	newAccess := random()
	_, rotated, err := db.RotateRefresh(r.Context(), oldHash, digest(newRefresh), digest(newAccess), h.Refresh.TTL(rg.Offline), owns)
	if err != nil {
		reject(503, "temporarily_unavailable")
		return
	}
	if !rotated {
		reject(400, "invalid_grant")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token":  newAccess,
		"token_type":    "Bearer",
		"expires_in":    599,
		"scope":         strings.Join(scopes, " "),
		"refresh_token": newRefresh,
	})
}

// NotifyLogout returns an authxly.NotifyLogout callback that signs an OIDC
// Back-Channel Logout 1.0 RS256 logout+jwt token and delivers it via HTTPS POST
// to the client's registered BackChannelLogoutURI. Clients without a configured
// BackChannelLogoutURI are skipped cleanly.
func (p *Provider) NotifyLogout(httpClient *http.Client) ax.NotifyLogout {
	return func(ctx context.Context, job ax.LogoutJob) error {
		if job.ClientID == "" || job.EventID == "" || (job.Subject == "" && job.SID == "") {
			return ax.ErrDenied
		}
		var targetURI string
		if cv, found, err := p.db.LookupClient(ctx, job.ClientID); err != nil {
			return err
		} else if found && cv.BackChannelLogoutURI != "" {
			targetURI = cv.BackChannelLogoutURI
		} else if cl, ok := p.cfg.client(job.ClientID); ok && cl.BackChannelLogoutURI != "" {
			targetURI = cl.BackChannelLogoutURI
		}
		if targetURI == "" {
			return nil
		}
		now := time.Now()
		if p.db.Now != nil {
			now = p.db.Now()
		}
		sid := job.SID
		if sid == "" && job.SessionRef != "" {
			sid = ax.SessionID(p.cfg.Issuer, job.ClientID, job.SessionRef)
		}
		claims := ax.BackChannelLogoutClaims{
			Issuer:   p.cfg.Issuer,
			Subject:  job.Subject,
			Audience: job.ClientID,
			IssuedAt: now.Unix(),
			Expires:  now.Add(2 * time.Minute).Unix(),
			JTI:      job.EventID,
			SID:      sid,
			Events:   map[string]any{ax.BackChannelLogoutEventURI: map[string]any{}},
		}
		payload, err := json.Marshal(claims)
		if err != nil {
			return err
		}
		alg := jose.RS256
		var signKey any = p.cfg.priv
		kid := p.cfg.kid
		if p.keySet != nil {
			sk, err := ax.ResolveSigningKey(ctx, p.keySet)
			if err != nil {
				return err
			}
			alg = jose.SignatureAlgorithm(sk.Algorithm)
			signKey = sk.Signer
			kid = sk.ID
		}
		signer, err := jose.NewSigner(
			jose.SigningKey{Algorithm: alg, Key: signKey},
			(&jose.SignerOptions{}).WithType("logout+jwt").WithHeader(jose.HeaderKey("kid"), kid),
		)
		if err != nil {
			return err
		}
		obj, err := signer.Sign(payload)
		if err != nil {
			return err
		}
		logoutToken, err := obj.CompactSerialize()
		if err != nil {
			return err
		}
		return ax.DeliverBackChannelHTTP(ctx, httpClient, targetURI, logoutToken)
	}
}

func (c Config) authenticateDeviceClient(r *http.Request, v url.Values) (Client, int, string) {
	if v.Has("client_secret") {
		return Client{}, 401, "invalid_client"
	}
	authHeaders := r.Header.Values("Authorization")
	if len(authHeaders) == 0 {
		if len(v["client_id"]) != 1 || v.Get("client_id") == "" {
			return Client{}, 401, "invalid_client"
		}
		e, found, err := c.resolveClient(r.Context(), v.Get("client_id"))
		if err != nil {
			return Client{}, 503, "temporarily_unavailable"
		}
		if !found || !e.Public {
			return Client{}, 401, "invalid_client"
		}
		return e, 0, ""
	}
	if len(authHeaders) != 1 || v.Has("client_id") {
		return Client{}, 401, "invalid_client"
	}
	id, secret, ok := r.BasicAuth()
	if !ok {
		return Client{}, 401, "invalid_client"
	}
	id, e1 := url.QueryUnescape(id)
	secret, e2 := url.QueryUnescape(secret)
	if e1 != nil || e2 != nil {
		return Client{}, 401, "invalid_client"
	}
	e, found, err := c.resolveClient(r.Context(), id)
	if err != nil {
		return Client{}, 503, "temporarily_unavailable"
	}
	if !found {
		return Client{}, 401, "invalid_client"
	}
	if err := c.verifyClientSecret(r.Context(), e, secret); err != nil {
		if errors.Is(err, ax.ErrDenied) {
			return Client{}, 401, "invalid_client"
		}
		return Client{}, 503, "temporarily_unavailable"
	}
	return e, 0, ""
}

func (c Config) beginDeviceAuth(w http.ResponseWriter, r *http.Request, db ax.Ledger, h Dependencies) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	reject := func(status int, errCode string) {
		w.Header().Set("Content-Type", "application/json")
		if status == 401 {
			w.Header().Set("WWW-Authenticate", `Basic realm="authxly"`)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"error":"`+errCode+`"}`)
	}
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/x-www-form-urlencoded" || r.URL.RawQuery != "" {
		reject(400, "invalid_request")
		return
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16384))
	if err != nil {
		reject(400, "invalid_request")
		return
	}
	v, err := url.ParseQuery(string(b))
	if err != nil {
		reject(400, "invalid_request")
		return
	}
	entry, status, errCode := c.authenticateDeviceClient(r, v)
	if status != 0 {
		reject(status, errCode)
		return
	}
	for k, vals := range v {
		if len(vals) != 1 || (k != "scope" && (!entry.Public || k != "client_id")) {
			reject(400, "invalid_request")
			return
		}
	}
	rawScope := v.Get("scope")
	if rawScope == "" {
		reject(400, "invalid_scope")
		return
	}
	scopes := strings.Split(rawScope, " ")
	seen := make(map[string]bool, len(scopes))
	for _, sc := range scopes {
		if sc == "" || seen[sc] || !slices.Contains(entry.Scopes, sc) {
			reject(400, "invalid_scope")
			return
		}
		seen[sc] = true
	}
	deviceCode := random()
	userCode, err := ax.GenerateUserCode()
	if err != nil {
		reject(503, "temporarily_unavailable")
		return
	}
	if err := db.BeginDevice(r.Context(), digest(deviceCode), userCode, entry.ID, c.Audience, scopes, h.Device.Lifetime(), h.Device.PollInterval()); err != nil {
		if errors.Is(err, ax.ErrDenied) {
			reject(400, "invalid_request")
			return
		}
		reject(503, "temporarily_unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"device_code":               deviceCode,
		"user_code":                 userCode,
		"verification_uri":          h.Device.VerificationURI,
		"verification_uri_complete": h.Device.VerificationURI + "?user_code=" + url.QueryEscape(userCode),
		"expires_in":                int64(h.Device.Lifetime() / time.Second),
		"interval":                  int64(h.Device.PollInterval() / time.Second),
	})
}

func (c Config) pollDevice(w http.ResponseWriter, r *http.Request, db ax.Ledger, h Dependencies, v url.Values) {
	reject := func(status int, errCode string) {
		w.Header().Set("Content-Type", "application/json")
		if status == 401 {
			w.Header().Set("WWW-Authenticate", `Basic realm="authxly"`)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"error":"`+errCode+`"}`)
	}
	entry, status, errCode := c.authenticateDeviceClient(r, v)
	if status != 0 {
		reject(status, errCode)
		return
	}
	for k, vals := range v {
		if len(vals) != 1 || (k != "grant_type" && k != "device_code" && (!entry.Public || k != "client_id")) {
			reject(400, "invalid_request")
			return
		}
	}
	rawCode := v.Get("device_code")
	if rawCode == "" {
		reject(400, "invalid_request")
		return
	}
	accessTok := random()
	res, err := db.PollDevice(r.Context(), digest(rawCode), entry.ID, digest(accessTok), h.Device.TokenTTL())
	if err != nil {
		reject(503, "temporarily_unavailable")
		return
	}
	switch res.Status {
	case ax.DevicePending:
		reject(400, string(ax.DevicePending))
	case ax.DeviceSlowDown:
		reject(400, string(ax.DeviceSlowDown))
	case ax.DeviceAccessDenied:
		reject(400, string(ax.DeviceAccessDenied))
	case ax.DeviceExpired:
		reject(400, string(ax.DeviceExpired))
	case ax.DeviceApproved:
		var rec record
		var scopeStr string
		if json.Unmarshal(res.Payload, &rec) == nil && len(rec.Code.Scopes) > 0 {
			if err := h.Bound(r.Context(), res.SessionRef, ax.Access{Subject: res.Subject, ClientID: entry.ID, Audience: c.Audience, Scopes: rec.Code.Scopes}); err != nil {
				_ = db.RevokeToken(r.Context(), digest(accessTok), func([]byte) bool { return true })
				if errors.Is(err, ax.ErrDenied) {
					reject(400, string(ax.DeviceAccessDenied))
					return
				}
				reject(503, "temporarily_unavailable")
				return
			}
			scopeStr = strings.Join(rec.Code.Scopes, " ")
		}
		out := map[string]any{
			"access_token": accessTok,
			"token_type":   "Bearer",
			"expires_in":   int64(h.Device.TokenTTL() / time.Second),
		}
		if scopeStr != "" {
			out["scope"] = scopeStr
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	default:
		reject(400, string(ax.DeviceExpired))
	}
}

func (c Config) exchangeToken(w http.ResponseWriter, r *http.Request, db ax.Ledger, h Dependencies, v url.Values) {
	reject := func(status int, errCode string) {
		w.Header().Set("Content-Type", "application/json")
		if status == 401 {
			w.Header().Set("WWW-Authenticate", `Basic realm="authxly"`)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"error":"`+errCode+`"}`)
	}
	if len(r.Header.Values("Authorization")) != 1 || v.Has("client_secret") || v.Has("client_id") {
		reject(401, "invalid_client")
		return
	}
	id, secret, ok := r.BasicAuth()
	if !ok {
		reject(401, "invalid_client")
		return
	}
	id, e1 := url.QueryUnescape(id)
	secret, e2 := url.QueryUnescape(secret)
	if e1 != nil || e2 != nil {
		reject(401, "invalid_client")
		return
	}
	entry, found, err := c.resolveClient(r.Context(), id)
	if err != nil {
		reject(503, "temporarily_unavailable")
		return
	}
	if !found {
		reject(401, "invalid_client")
		return
	}
	if err := c.verifyClientSecret(r.Context(), entry, secret); err != nil {
		if errors.Is(err, ax.ErrDenied) {
			reject(401, "invalid_client")
			return
		}
		reject(503, "temporarily_unavailable")
		return
	}
	for k, vals := range v {
		if len(vals) != 1 {
			reject(400, "invalid_request")
			return
		}
		switch k {
		case "grant_type", "subject_token", "subject_token_type", "audience", "resource", "scope", "requested_token_type", "actor_token", "actor_token_type":
		default:
			reject(400, "invalid_request")
			return
		}
	}
	subTok := v.Get("subject_token")
	if subTok == "" || v.Get("subject_token_type") != ax.TokenTypeAccessToken {
		reject(400, "invalid_request")
		return
	}
	reqType := v.Get("requested_token_type")
	if reqType != "" && reqType != ax.TokenTypeAccessToken {
		reject(400, "invalid_request")
		return
	}
	actorTok := v.Get("actor_token")
	actorType := v.Get("actor_token_type")
	if (actorTok != "") != (actorType != "") {
		reject(400, "invalid_request")
		return
	}
	if actorTok != "" && (!h.Exchange.AllowDelegation || actorType != ax.TokenTypeAccessToken) {
		reject(400, "invalid_request")
		return
	}

	ref, body, _, offlineSurvives, err := db.InspectAccessToken(r.Context(), digest(subTok))
	if err != nil {
		reject(503, "temporarily_unavailable")
		return
	}
	if body == nil {
		reject(400, "invalid_grant")
		return
	}
	var srcRec record
	if json.Unmarshal(body, &srcRec) != nil || srcRec.Version != 1 || srcRec.Issuer != c.Issuer || srcRec.Code.Subject == "" {
		reject(400, "invalid_grant")
		return
	}
	srcAccess := ax.Access{Subject: srcRec.Code.Subject, ClientID: srcRec.ClientID, Audience: srcRec.Audience, Scopes: srcRec.Code.Scopes}
	if err := h.BoundRefresh(r.Context(), ref, srcAccess, offlineSurvives); err != nil {
		if errors.Is(err, ax.ErrDenied) {
			reject(400, "invalid_grant")
			return
		}
		reject(503, "temporarily_unavailable")
		return
	}

	var actorSub, actorClient string
	if actorTok != "" {
		aRef, aBody, _, aOffline, err := db.InspectAccessToken(r.Context(), digest(actorTok))
		if err != nil {
			reject(503, "temporarily_unavailable")
			return
		}
		if aBody == nil {
			reject(400, "invalid_grant")
			return
		}
		var aRec record
		if json.Unmarshal(aBody, &aRec) == nil && aRec.Version == 1 && aRec.Issuer == c.Issuer && aRec.Code.Subject != "" {
			aAcc := ax.Access{Subject: aRec.Code.Subject, ClientID: aRec.ClientID, Audience: aRec.Audience, Scopes: aRec.Code.Scopes}
			if err := h.BoundRefresh(r.Context(), aRef, aAcc, aOffline); err != nil {
				if errors.Is(err, ax.ErrDenied) {
					reject(400, "invalid_grant")
					return
				}
				reject(503, "temporarily_unavailable")
				return
			}
			actorSub = aRec.Code.Subject
			actorClient = aRec.ClientID
		} else {
			reject(400, "invalid_grant")
			return
		}
	}

	targetAud := v.Get("audience")
	if targetAud == "" {
		targetAud = v.Get("resource")
	}
	if targetAud == "" {
		targetAud = c.Audience
	}
	var reqScopes []string
	if rawScope := v.Get("scope"); rawScope != "" {
		reqScopes = strings.Split(rawScope, " ")
	}
	dec, err := h.AuthorizeExchange(r.Context(), ax.TokenExchangeRequest{
		ClientID:           entry.ID,
		Subject:            srcRec.Code.Subject,
		SourceClientID:     srcRec.ClientID,
		SourceAudience:     srcRec.Audience,
		SourceScopes:       srcRec.Code.Scopes,
		TargetAudience:     targetAud,
		RequestedScopes:    reqScopes,
		ActorSubject:       actorSub,
		ActorClientID:      actorClient,
		RequestedTokenType: ax.TokenTypeAccessToken,
	})
	if err != nil {
		if errors.Is(err, ax.ErrDenied) {
			reject(400, "access_denied")
			return
		}
		reject(503, "temporarily_unavailable")
		return
	}
	exRec := record{
		Version:  1,
		Issuer:   c.Issuer,
		Audience: dec.Audience,
		ClientID: entry.ID,
		Code: snapshot{
			Subject: srcRec.Code.Subject,
			Scopes:  slices.Clone(dec.Scopes),
		},
		Open: slices.Contains(dec.Scopes, "openid"),
	}
	exBody, err := json.Marshal(exRec)
	if err != nil {
		reject(503, "temporarily_unavailable")
		return
	}
	newTok := random()
	issued, err := db.PublishExchange(r.Context(), digest(random()), digest(newTok), ref, entry.ID, srcRec.Code.Subject, dec.Audience, exBody, dec.TTL)
	if err != nil {
		if errors.Is(err, ax.ErrDenied) {
			reject(400, "invalid_grant")
			return
		}
		reject(503, "temporarily_unavailable")
		return
	}
	if !issued {
		reject(400, "invalid_grant")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token":      newTok,
		"issued_token_type": ax.TokenTypeAccessToken,
		"token_type":        "Bearer",
		"expires_in":        int64(dec.TTL / time.Second),
		"scope":             strings.Join(dec.Scopes, " "),
	})
}

func (c Config) pushAuthRequest(w http.ResponseWriter, r *http.Request, db ax.Ledger, h Dependencies) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	reject := func(status int, errCode string) {
		w.Header().Set("Content-Type", "application/json")
		if status == 401 {
			w.Header().Set("WWW-Authenticate", `Basic realm="authxly"`)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"error":"`+errCode+`"}`)
	}
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/x-www-form-urlencoded" || r.URL.RawQuery != "" {
		reject(400, "invalid_request")
		return
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16384))
	if err != nil {
		reject(400, "invalid_request")
		return
	}
	v, err := url.ParseQuery(string(b))
	if err != nil || v.Has("request_uri") || v.Has("client_secret") {
		reject(400, "invalid_request")
		return
	}
	var entry Client
	authHeaders := r.Header.Values("Authorization")
	if len(authHeaders) == 0 {
		if len(v["client_id"]) != 1 || v.Get("client_id") == "" {
			reject(401, "invalid_client")
			return
		}
		e, found, err := c.resolveClient(r.Context(), v.Get("client_id"))
		if err != nil {
			reject(503, "temporarily_unavailable")
			return
		}
		if !found || !e.Public {
			reject(401, "invalid_client")
			return
		}
		entry = e
	} else {
		if len(authHeaders) != 1 {
			reject(401, "invalid_client")
			return
		}
		id, secret, ok := r.BasicAuth()
		if !ok {
			reject(401, "invalid_client")
			return
		}
		id, e1 := url.QueryUnescape(id)
		secret, e2 := url.QueryUnescape(secret)
		if e1 != nil || e2 != nil {
			reject(401, "invalid_client")
			return
		}
		if v.Has("client_id") && (len(v["client_id"]) != 1 || v.Get("client_id") != id) {
			reject(401, "invalid_client")
			return
		}
		e, found, err := c.resolveClient(r.Context(), id)
		if err != nil {
			reject(503, "temporarily_unavailable")
			return
		}
		if !found {
			reject(401, "invalid_client")
			return
		}
		if err := c.verifyClientSecret(r.Context(), e, secret); err != nil {
			if errors.Is(err, ax.ErrDenied) {
				reject(401, "invalid_client")
				return
			}
			reject(503, "temporarily_unavailable")
			return
		}
		entry = e
	}
	if v.Has("request") {
		if h.JAR == nil || len(v["request"]) != 1 {
			reject(400, "invalid_request")
			return
		}
		clientKeys, err := h.JAR.ClientKeys(r.Context(), entry.ID)
		if err != nil {
			reject(503, "temporarily_unavailable")
			return
		}
		verified, err := ax.VerifyRequestObject(ax.JARVerifyInput{
			RequestObject: v.Get("request"),
			ClientID:      entry.ID,
			Issuer:        c.Issuer,
			Keys:          clientKeys,
			MaxLifetime:   h.JAR.LifetimeLimit(),
			ClockSkew:     h.JAR.Skew(),
		})
		if err != nil {
			reject(400, "invalid_request_object")
			return
		}
		v = verified
	} else if h.JAR != nil && h.JAR.RequireJAR {
		reject(400, "invalid_request")
		return
	}
	v.Set("client_id", entry.ID)
	if !c.registered(r.Context(), v) {
		reject(400, "invalid_request")
		return
	}
	reqURI := ax.PARRequestURIPrefix + random()
	if _, err := db.PushAuthRequest(r.Context(), digest(reqURI), entry.ID, v.Encode(), h.PAR.Lifetime()); err != nil {
		if errors.Is(err, ax.ErrDenied) {
			reject(400, "invalid_request")
			return
		}
		reject(503, "temporarily_unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"request_uri": reqURI,
		"expires_in":  int64(h.PAR.Lifetime() / time.Second),
	})
}

// Decorate keeps the original provider usable and returns an independent chain.
func (p *Provider) Decorate(ds ...ax.Decorator) (http.Handler, error) {
	return endpointRoutes().Decorate(p, ds...)
}
