package fosite

import (
	"context"
	"crypto/x509"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	jose "github.com/go-jose/go-jose/v4"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/check"
	"github.com/apus-run/authxly/internal/endpoints"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/internal/ssohttp"
)

func (c Config) checkBinding(ctx context.Context, db ledger.Ledger, h Dependencies, hash string, userInfo bool) (ledger.AccessToken, error) {
	token, err := db.InspectAccessToken(ctx, hash)
	if err != nil {
		return ledger.AccessToken{}, err
	}
	if token.ID == "" || userInfo && (!slices.Contains(token.Scopes, "openid") || token.Audience != c.Audience) {
		return ledger.AccessToken{}, ax.ErrDenied
	}
	a := token.Access()
	ref := string(token.SessionRef)
	return token, h.BoundRefresh(ctx, ref, a, token.OfflineSurvivesLogout)
}

// One local issuer. The host supplies login and policy, never protocol routes.
type Dependencies = ax.Dependencies

const (
	authorizePath = "/authorize"
	tokenPath     = "/token"
	userInfoPath  = "/userinfo"
)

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

// New builds a single-issuer OAuth2 and OpenID Connect provider.
// Use NewService for machine-to-machine access without browser endpoints.
func New(c Config, h Dependencies, layers ...ax.EndpointMiddleware) (http.Handler, error) {
	switch {
	case len(c.Secret) < 32:
		return nil, fmt.Errorf("fosite: secret must contain at least 32 bytes")
	case h.Extensions.Device != nil && !ax.ValidRedirectURI(h.Extensions.Device.VerificationURI, false):
		return nil, fmt.Errorf("fosite: invalid Device VerificationURI")
	case h.Extensions.Exchange != nil && h.Extensions.Exchange.Allow == nil:
		return nil, fmt.Errorf("fosite: missing Exchange.Allow")
	case h.Extensions.Exchange != nil && !h.Extensions.Exchange.AllowsDepth(1):
		return nil, fmt.Errorf("fosite: invalid Exchange.MaxChainDepth")
	case h.Extensions.JAR != nil && h.Extensions.JAR.ClientKeys == nil:
		return nil, fmt.Errorf("fosite: missing JAR.ClientKeys")
	}
	if err := ssohttp.Validate(h); err != nil {
		return nil, err
	}
	if err := c.prepareClients(&h); err != nil {
		return nil, err
	}
	db := ledger.Ledger{Store: h.Store, Issuer: c.Issuer, Registry: h.ClientRegistry}
	keys, err := c.signingKeys(h.KeySet)
	if err != nil {
		return nil, err
	}
	mux := new(endpoints.Router)
	metadata := c.mountOAuth(mux, db, h)
	mux.HandleFunc(ax.EndpointDiscovery, "GET "+endpoints.OIDCMetadata, func(w http.ResponseWriter, r *http.Request) {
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
		if h.Extensions.Device != nil {
			m["device_authorization_endpoint"] = c.Issuer + "/device/authorize"
		}
		if h.Extensions.PAR != nil {
			m["pushed_authorization_request_endpoint"] = c.Issuer + "/par"
			if h.Extensions.PAR.RequirePAR {
				m["require_pushed_authorization_requests"] = true
			}
		}
		if h.Extensions.JAR != nil {
			m["request_parameter_supported"] = true
			m["request_object_signing_alg_values_supported"] = []string{ax.AlgES256, ax.AlgEdDSA, ax.AlgRS256}
			if h.Extensions.JAR.RequireJAR {
				m["require_signed_request_object"] = true
			}
		}
		if h.Browser.EndSession != nil {
			m["end_session_endpoint"] = c.Issuer + "/logout"
			if c.BackChannelLogout {
				m["backchannel_logout_supported"] = true
				m["backchannel_logout_session_supported"] = true
			}
		}
		jsonout(w, m)
	})
	mux.HandleFunc(ax.EndpointJWKS, "GET /jwks", func(w http.ResponseWriter, r *http.Request) {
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
	if h.Browser.EndSession != nil {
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
		mux.Handle(ax.EndpointLogout, "/logout", logoutSvc.Handler())
	}
	if h.Extensions.Device != nil {
		mux.HandleFunc(ax.EndpointDevice, "POST /device/authorize", func(w http.ResponseWriter, r *http.Request) {
			c.beginDeviceAuth(w, r, db, h)
		})
	}
	if h.Extensions.PAR != nil {
		mux.HandleFunc(ax.EndpointPAR, "POST /par", func(w http.ResponseWriter, r *http.Request) {
			c.pushAuthRequest(w, r, db, h)
		})
	}
	mux.HandleFunc(ax.EndpointUserInfo, "GET "+userInfoPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || token == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="authxly"`)
			w.WriteHeader(401)
			return
		}
		verified, err := c.checkBinding(r.Context(), db, h, digest(token), true)
		access := verified.Access()
		if err != nil {
			if ax.IsDenied(err) {
				w.Header().Set("WWW-Authenticate", `Bearer realm="authxly", error="invalid_token"`)
				w.WriteHeader(401)
				return
			}
			w.WriteHeader(503)
			return
		}
		out, err := h.ResolveClaims(r.Context(), ax.ClaimsRequest{
			Subject: access.Subject, ClientID: access.ClientID, Audience: c.Audience, GrantedScopes: access.Scopes, Target: ax.ClaimsTargetUserInfo,
		})
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if out == nil {
			out = map[string]any{}
		}
		out["sub"] = access.Subject
		jsonout(w, out)
	})
	if err := interaction(mux, db, h, c); err != nil {
		return nil, err
	}

	handler, err := mux.Handler(nil, layers...)
	if err != nil {
		return nil, err
	}
	return endpoints.Mount(handler, func(*http.Request) string { return c.Issuer }, c.serviceOnly), nil
}

func digest(s string) string { return ssohttp.Digest(s) }
func random() string         { return ssohttp.RandomToken() }

func (c *Config) signingKeys(keySet ax.KeySet) (jose.JSONWebKeySet, error) {
	c.Key = slices.Clone(c.Key)
	keys := jose.JSONWebKeySet{}
	if keySet != nil {
		if check.Nil(keySet) || len(c.Key) != 0 || len(c.VerificationKeys) != 0 {
			return jose.JSONWebKeySet{}, fmt.Errorf("fosite: choose KeySet or static signing keys")
		}
		_, err := ax.ResolveSigningKey(context.Background(), keySet)
		if err != nil {
			return jose.JSONWebKeySet{}, fmt.Errorf("fosite: invalid KeySet: %w", err)
		}
	} else {
		key, err := x509.ParsePKCS1PrivateKey(c.Key)
		if err != nil {
			return jose.JSONWebKeySet{}, err
		}
		if key.N.BitLen() < 2048 {
			return jose.JSONWebKeySet{}, fmt.Errorf("RSA key too short")
		}
		c.priv = key
		active := x509.MarshalPKCS1PublicKey(&key.PublicKey)
		c.kid = digest(string(active))
		ids := map[string]bool{}
		for _, der := range append([][]byte{active}, c.VerificationKeys...) {
			pub, err := x509.ParsePKCS1PublicKey(der)
			kid := digest(string(der))
			if err != nil || pub.N.BitLen() < 2048 || ids[kid] {
				return jose.JSONWebKeySet{}, fmt.Errorf("invalid or duplicate verification key")
			}
			ids[kid] = true
			keys.Keys = append(keys.Keys, jose.JSONWebKey{Key: pub, KeyID: kid, Use: "sig", Algorithm: "RS256"})
		}
	}
	return keys, nil
}
