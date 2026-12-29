package fosite

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/check"
	"github.com/apus-run/authxly/internal/ssohttp"
	jose "github.com/go-jose/go-jose/v4"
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

// New builds a single-issuer OAuth2 and OpenID Connect provider.
// Use NewService for machine-to-machine access without browser endpoints.
func New(c Config, h Dependencies) (*Provider, error) {
	switch {
	case len(c.Secret) < 32:
		return nil, fmt.Errorf("fosite: secret must contain at least 32 bytes")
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
	if err := c.prepareClients(h); err != nil {
		return nil, err
	}
	db := ax.Ledger{Store: h.Store, Issuer: c.Issuer}
	c.Key = slices.Clone(c.Key)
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
	metadata := c.mountOAuth(mux, db, h)
	hasBackChannel := slices.ContainsFunc(c.Clients, func(v Client) bool { return v.BackChannelLogoutURI != "" })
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
		m := maps.Clone(metadata)
		m["authorization_endpoint"] = c.Issuer + authorizePath
		m["jwks_uri"] = c.Issuer + "/jwks"
		m["userinfo_endpoint"] = c.Issuer + userInfoPath
		m["response_types_supported"] = []string{"code"}
		m["subject_types_supported"] = []string{"public"}
		m["code_challenge_methods_supported"] = []string{"S256"}
		m["id_token_signing_alg_values_supported"] = signingAlgs
		m["authorization_response_iss_parameter_supported"] = true
		if h.Device != nil {
			m["device_authorization_endpoint"] = c.Issuer + "/device/authorize"
		}
		if h.PAR != nil {
			m["pushed_authorization_request_endpoint"] = c.Issuer + "/par"
			if h.PAR.RequirePAR {
				m["require_pushed_authorization_requests"] = true
			}
		}
		if h.JAR != nil {
			m["request_parameter_supported"] = true
			m["request_object_signing_alg_values_supported"] = []string{ax.AlgES256, ax.AlgEdDSA, ax.AlgRS256}
			if h.JAR.RequireJAR {
				m["require_signed_request_object"] = true
			}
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
	ops, err := endpointRoutes().Bind(p)
	if err != nil {
		return nil, err
	}
	p.methods = ops
	return p, nil
}

func digest(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
func random() string         { var b [32]byte; rand.Read(b[:]); return hex.EncodeToString(b[:]) }

// Decorate keeps the original provider usable and returns an independent chain.
func (p *Provider) Decorate(ds ...ax.Decorator) (http.Handler, error) {
	return endpointRoutes().Decorate(p, ds...)
}
