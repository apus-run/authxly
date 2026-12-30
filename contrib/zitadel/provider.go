// Package zitadel assembles a ZITADEL OP with host-owned interaction routes.
package zitadel

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"

	ax "github.com/apus-run/authxly"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/apus-run/authxly/internal/check"
	"github.com/apus-run/authxly/internal/ssohttp"
	"github.com/apus-run/authxly/internal/tokenhttp"
)

type methods = ax.Provider
type Provider struct {
	methods
	mux    *http.ServeMux
	routes ax.Routes
}

var _ ax.Provider = (*Provider)(nil)
var _ http.Handler = (*Provider)(nil)

// New uses Dependencies.Browser.UI with the ledger adapter. Pass nil for login in that
// case. A native OP with other storage requires its own /login/ handler.
func New(p op.OpenIDProvider, login http.Handler) (*Provider, error) {
	if check.Nil(p) {
		return nil, errors.New("zitadel: provider required")
	}
	routes := ax.Routes{Authorize: p.AuthorizationEndpoint().Relative(), Token: p.TokenEndpoint().Relative(), UserInfo: p.UserinfoEndpoint().Relative(), Discovery: oidc.DiscoveryEndpoint, JWKS: p.KeysEndpoint().Relative()}
	loginPath := func(path string) bool { return path == "/login" || strings.HasPrefix(path, "/login/") }
	for _, v := range []string{routes.Authorize, routes.Token, routes.UserInfo, routes.JWKS} {
		if v == "" || loginPath(v) {
			return nil, errors.New("zitadel: missing endpoint or login route conflict")
		}
	}
	mux := http.NewServeMux()
	ops, e := routes.Bind(mux)
	if e != nil {
		return nil, e
	}
	if st, ok := p.Storage().(*Storage); ok {
		if login != nil {
			return nil, errors.New("zitadel: use Dependencies.Browser.UI with ledger storage")
		}
		flow := &ssohttp.Flow{Host: st.deps, Audience: st.audience, Issuer: op.IssuerFromContext, Callback: op.AuthCallbackURL(p)}
		mux.Handle(routes.Authorize, browser(flow, p))

		ip, rp, ep := p.IntrospectionEndpoint().Relative(), p.RevocationEndpoint().Relative(), p.EndSessionEndpoint().Relative()
		callback := routes.Authorize + "/callback"
		seen := map[string]bool{routes.Authorize: true, routes.Token: true, routes.Discovery: true, routes.JWKS: true, routes.UserInfo: true}
		for _, v := range []string{callback, ip, rp, ep} {
			if v == "" || v == "/" || seen[v] || loginPath(v) || strings.ContainsAny(v, "{} ?#%") || strings.HasSuffix(v, "/") {
				return nil, errors.New("zitadel: invalid optional service route")
			}
			seen[v] = true
		}
		// The native OP otherwise reports storage outages as 400 or 403
		// and can expose the underlying error on the callback.
		checked := withDependencyErrors(p)
		mux.Handle(callback, browser(flow, checked))
		mux.Handle(routes.Token, checked)
		mux.Handle(routes.UserInfo, checked)
		intercept := op.NewIssuerInterceptor(p.IssuerFromRequest)
		enabled := st.deps.Tokens.ResourceAuth != nil
		logoutEnabled := st.deps.Browser.EndSession != nil
		mux.Handle("GET "+oidc.DiscoveryEndpoint, intercept.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			m := op.CreateDiscoveryConfig(r.Context(), p, st)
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
			mux.Handle(ep, http.NotFoundHandler())
		} else {
			logoutSvc := ssohttp.LogoutService{
				Host:   st.deps,
				Issuer: p.IssuerFromRequest,
				VerifyHint: func(ctx context.Context, raw string) (string, string, bool) {
					return verifyIDTokenHint(ctx, raw, op.IssuerFromContext(ctx), st)
				},
			}
			mux.Handle(ep, intercept.Handler(logoutSvc.Handler()))
		}
		if !enabled {
			mux.Handle(ip, http.NotFoundHandler())
			mux.Handle(rp, http.NotFoundHandler())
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
			mux.Handle(ip, intercept.Handler(svc.Handler(false)))
			mux.Handle(rp, intercept.Handler(svc.Handler(true)))
		}
		if err := flow.Mount(mux, intercept.Handler); err != nil {
			return nil, err
		}
	} else {
		if check.Nil(login) {
			return nil, errors.New("zitadel: native login required")
		}
		mux.Handle("/login/", login)
	}
	mux.Handle("/", p)
	return &Provider{ops, mux, routes}, nil
}
func (p *Provider) ServeHTTP(w http.ResponseWriter, r *http.Request) { p.mux.ServeHTTP(w, r) }
func (p *Provider) Decorate(ds ...ax.Decorator) (http.Handler, error) {
	return p.routes.Decorate(p, ds...)
}
func NewDecorated(p op.OpenIDProvider, login http.Handler, ds ...ax.Decorator) (http.Handler, error) {
	base, e := New(p, login)
	if e != nil {
		return nil, e
	}
	return base.Decorate(ds...)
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
	sig, err := jose.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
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
