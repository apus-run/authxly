// Package zitadel assembles a ZITADEL OP with host-owned interaction routes.
package zitadel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/check"
	"github.com/apus-run/authxly/internal/endpoints"
	"github.com/apus-run/authxly/internal/ssohttp"
	"github.com/apus-run/authxly/internal/tokenhttp"
)

// New uses Browser.UI with the ledger adapter. Pass nil for login in that
// case. A native OP with other storage requires its own /login/ handler.
func New(p op.OpenIDProvider, login http.Handler, layers ...ax.EndpointMiddleware) (http.Handler, error) {
	if check.Nil(p) {
		return nil, fmt.Errorf("zitadel: provider required: %w", ax.ErrInvalid)
	}
	authorize, token := p.AuthorizationEndpoint().Relative(), p.TokenEndpoint().Relative()
	userinfo, keys := p.UserinfoEndpoint().Relative(), p.KeysEndpoint().Relative()
	callback := authorize + "/callback"
	device := p.DeviceAuthorizationEndpoint().Relative()
	ip, rp, ep := p.IntrospectionEndpoint().Relative(), p.RevocationEndpoint().Relative(), p.EndSessionEndpoint().Relative()
	for _, v := range []string{authorize, token, userinfo, keys, ip, rp, ep, device} {
		if v == "/login" || strings.HasPrefix(v, "/login/") {
			return nil, fmt.Errorf("zitadel: login route conflict: %w", ax.ErrInvalid)
		}
	}
	mux := new(endpoints.Router)
	mux.Handle(ax.EndpointJWKS, keys, p)
	if st, ok := p.Storage().(*Storage); ok {
		if login != nil {
			return nil, fmt.Errorf("zitadel: use Browser.UI with ledger storage: %w", ax.ErrInvalid)
		}
		mux.Block(device)
		flow := &ssohttp.Flow{Host: st.deps, Audience: st.audience, Issuer: op.IssuerFromContext, Callback: op.AuthCallbackURL(p)}
		mux.Handle(ax.EndpointAuthorize, authorize, browser(flow, p))

		// The native OP otherwise reports storage outages as 400 or 403
		// and can expose the underlying error on the callback.
		checked := withDependencyErrors(p)
		mux.Handle(ax.EndpointCallback, callback, browser(flow, checked))
		mux.Handle(ax.EndpointToken, token, checked)
		mux.Handle(ax.EndpointUserInfo, userinfo, checked)
		intercept := op.NewIssuerInterceptor(p.IssuerFromRequest)
		enabled := st.deps.Tokens.ResourceAuth != nil
		logoutEnabled := st.deps.Browser.EndSession != nil
		mux.Handle(ax.EndpointDiscovery, "GET "+oidc.DiscoveryEndpoint, intercept.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			m := op.CreateDiscoveryConfig(r.Context(), p, st)
			// The native discovery helper represents a key lookup failure as an empty list.
			if st.deps.KeySet != nil && len(m.IDTokenSigningAlgValuesSupported) == 0 {
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			// The native defaults include flows the ledger adapter cannot serve.
			m.GrantTypesSupported = []oidc.GrantType{oidc.GrantTypeCode}
			m.ResponseTypesSupported = []string{string(oidc.ResponseTypeCode)}
			m.TokenEndpointAuthMethodsSupported = []oidc.AuthMethod{oidc.AuthMethodBasic}
			m.TokenEndpointAuthSigningAlgValuesSupported = nil
			m.DeviceAuthorizationEndpoint = ""
			m.RequestParameterSupported = false
			m.RequestObjectSigningAlgValuesSupported = nil
			m.BackChannelLogoutSupported = false
			m.BackChannelLogoutSessionSupported = false
			// Explicitly configured scopes can alias the host's slice.
			m.ScopesSupported = slices.DeleteFunc(slices.Clone(m.ScopesSupported), func(scope string) bool {
				return scope == oidc.ScopeOfflineAccess
			})
			m.RevocationEndpointAuthSigningAlgValuesSupported = nil
			m.IntrospectionEndpointAuthSigningAlgValuesSupported = nil
			m.RevocationEndpointAuthMethodsSupported = nil
			m.IntrospectionEndpointAuthMethodsSupported = nil
			if !enabled {
				m.RevocationEndpoint = ""
				m.IntrospectionEndpoint = ""
			} else {
				m.IntrospectionEndpointAuthMethodsSupported = []oidc.AuthMethod{oidc.AuthMethodBasic}
				m.RevocationEndpointAuthMethodsSupported = []oidc.AuthMethod{oidc.AuthMethodBasic}
			}
			if !logoutEnabled {
				m.EndSessionEndpoint = ""
			}
			op.Discover(w, m)
		}))
		if !logoutEnabled {
			mux.Block(ep)
		} else {
			logoutSvc := ssohttp.LogoutService{
				Host:   st.deps,
				Issuer: p.IssuerFromRequest,
				VerifyHint: func(ctx context.Context, raw string) (string, string, bool) {
					return verifyIDTokenHint(ctx, raw, op.IssuerFromContext(ctx), st)
				},
			}
			mux.Handle(ax.EndpointLogout, ep, intercept.Handler(logoutSvc.Handler()))
		}
		if !enabled {
			mux.Block(ip)
			mux.Block(rp)
		} else {
			svc := tokenhttp.Service{Host: st.deps, Issuer: p.IssuerFromRequest,
				Client: func(c context.Context, id, secret string) error {
					if _, err := st.GetClientByClientID(c, id); err != nil {
						return err
					}
					return st.deps.VerifyClient(c, id, secret)
				},
				Resolve: func(raw string) (string, string) {
					plain, e := p.Crypto().Decrypt(raw)
					if e != nil {
						return "", ""
					}
					id, sub, ok := strings.Cut(plain, ":")
					if !ok || id == "" || sub == "" {
						return "", ""
					}
					return hash(id), sub
				},
			}
			mux.Handle(ax.EndpointIntrospect, ip, intercept.Handler(svc.Handler(false)))
			mux.Handle(ax.EndpointRevoke, rp, intercept.Handler(svc.Handler(true)))
		}
		if err := flow.Mount(mux, intercept.Handler); err != nil {
			return nil, err
		}
	} else {
		if check.Nil(login) {
			return nil, fmt.Errorf("zitadel: native login required: %w", ax.ErrInvalid)
		}
		mux.Handle(ax.EndpointDiscovery, oidc.DiscoveryEndpoint, p)
		mux.Handle(ax.EndpointAuthorize, authorize, p)
		mux.Handle(ax.EndpointCallback, callback, p)
		mux.Handle(ax.EndpointToken, token, p)
		mux.Handle(ax.EndpointUserInfo, userinfo, p)
		mux.Handle(ax.EndpointIntrospect, ip, p)
		mux.Handle(ax.EndpointRevoke, rp, p)
		mux.Handle(ax.EndpointLogout, ep, p)
		if _, enabled := p.Storage().(op.DeviceAuthorizationStorage); enabled {
			mux.Handle(ax.EndpointDevice, device, p)
		}
		native := http.NewServeMux()
		native.Handle("/login/", login)
		native.Handle("/", p)
		return mux.Handler(native, layers...)
	}
	handler, err := mux.Handler(p, layers...)
	if err != nil {
		return nil, err
	}
	issuer := p.IssuerFromRequest
	if st, ok := p.Storage().(*Storage); ok {
		issuer = func(r *http.Request) string {
			v := p.IssuerFromRequest(r)
			if v != st.deps.Issuer {
				return ""
			}
			return v
		}
	}
	return endpoints.Mount(handler, issuer, false), nil
}

type dependencyKey struct{}

type endpointResponse struct {
	http.ResponseWriter
	failure    int
	signingKey op.SigningKey
}

func endpoint(ctx context.Context) *endpointResponse {
	out, _ := ctx.Value(dependencyKey{}).(*endpointResponse)
	return out
}

func (w *endpointResponse) WriteHeader(status int) {
	if w.failure != 0 {
		return
	}
	// Native errors after Publish may include signer or storage details.
	if status >= 500 {
		w.failure = status
		return
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *endpointResponse) Write(b []byte) (int, error) {
	if w.failure != 0 {
		return len(b), nil
	}
	return w.ResponseWriter.Write(b)
}

// Preserve ordinary protocol responses without buffering. Only explicit
// dependency failures override the native status with 503.
func withDependencyErrors(next http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		out := &endpointResponse{ResponseWriter: w}
		next.ServeHTTP(out, r.WithContext(context.WithValue(r.Context(), dependencyKey{}, out)))
		if out.failure != 0 {
			w.Header().Del("Location")
			w.Header().Del("Content-Length")
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(out.failure)
			_ = json.NewEncoder(w).Encode(oidc.ErrServerError())
		}
	}
}

func dependencyError(ctx context.Context, err error) error {
	if ax.IsDenied(err) {
		return ax.ErrDenied
	}
	if state := endpoint(ctx); state != nil {
		state.failure = http.StatusServiceUnavailable
	}
	return oidc.ErrServerError()
}

func verifyIDTokenHint(ctx context.Context, raw, issuer string, st *Storage) (string, string, bool) {
	sig, err := jose.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256, jose.ES256, jose.EdDSA})
	if err != nil || len(sig.Signatures) != 1 {
		return "", "", false
	}
	keys, err := st.KeySet(ctx)
	if err != nil {
		return "", "", false
	}
	kid := sig.Signatures[0].Header.KeyID
	var payload []byte
	for _, k := range keys {
		if kid != "" && k.ID() != kid {
			continue
		}
		if b, err := sig.Verify(k.Key()); err == nil {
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
