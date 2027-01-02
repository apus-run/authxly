package providercheck_test

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	s "github.com/zitadel/oidc/v3/example/server/storage"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	ax "github.com/apus-run/authxly"
	f "github.com/apus-run/authxly/contrib/fosite"
	z "github.com/apus-run/authxly/contrib/zitadel"
	"github.com/apus-run/authxly/storage/memory"
)

// A22: the same confidential, code-only setup must advertise the same flows.
func TestDiscoveryCapabilities(t *testing.T) {
	const issuer = "https://op.example"
	host := makeHost()
	deps := setup{
		Config: ax.Config{Store: memory.New(), Clients: testClients(t, rand.Text()+rand.Text()), Status: host, Policy: host.policy},
		HTTP:   f.Config{Browser: ax.Browser{Login: host.login, UI: testUI(func(http.ResponseWriter, *http.Request, ax.FormPrompt) { t.Fatal("unexpected consent") })}},
	}
	read := func(t *testing.T, handler http.Handler) oidc.DiscoveryConfiguration {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", issuer+oidc.DiscoveryEndpoint, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("discovery: HTTP %d", w.Code)
		}
		var m oidc.DiscoveryConfiguration
		check(t, json.Unmarshal(w.Body.Bytes(), &m))
		return m
	}
	codeOnly := func(t *testing.T, m oidc.DiscoveryConfiguration) {
		t.Helper()
		if !slices.Equal(m.GrantTypesSupported, []oidc.GrantType{oidc.GrantTypeCode}) ||
			!slices.Equal(m.ResponseTypesSupported, []string{"code"}) ||
			!slices.Equal(m.TokenEndpointAuthMethodsSupported, []oidc.AuthMethod{oidc.AuthMethodBasic}) ||
			!slices.Equal(m.CodeChallengeMethodsSupported, []oidc.CodeChallengeMethod{oidc.CodeChallengeMethodS256}) {
			t.Errorf("grants=%v responses=%v auth=%v PKCE=%v", m.GrantTypesSupported, m.ResponseTypesSupported, m.TokenEndpointAuthMethodsSupported, m.CodeChallengeMethodsSupported)
		}
		if slices.Contains(m.ScopesSupported, oidc.ScopeOfflineAccess) || m.DeviceAuthorizationEndpoint != "" ||
			len(m.TokenEndpointAuthSigningAlgValuesSupported) != 0 || m.BackChannelLogoutSupported || m.BackChannelLogoutSessionSupported ||
			m.RequestParameterSupported || len(m.RequestObjectSigningAlgValuesSupported) != 0 {
			t.Error("discovery advertised capabilities outside the code flow")
		}
	}
	for _, engine := range []string{"fosite", "zitadel"} {
		t.Run(engine, func(t *testing.T) {
			codeOnly(t, read(t, build(t, engine, issuer, "", deps)))
		})
	}
	t.Run("native-options", func(t *testing.T) {
		cfg := &op.Config{
			CryptoKeyId:                       "test",
			CodeMethodS256:                    true,
			AuthMethodPost:                    true,
			AuthMethodPrivateKeyJWT:           true,
			GrantTypeRefreshToken:             true,
			RequestObjectSupported:            true,
			BackChannelLogoutSupported:        true,
			BackChannelLogoutSessionSupported: true,
			SupportedScopes:                   []string{"openid", "offline_access", "orders.read"},
		}
		rand.Read(cfg.CryptoKey[:])
		wrap := func(base op.Storage) http.Handler {
			p, err := op.NewProvider(cfg, base, op.StaticIssuer(issuer), op.WithCustomTokenEndpoint(op.NewEndpoint("tenant/token")))
			check(t, err)
			var login http.Handler
			if _, ok := base.(*z.Storage); !ok {
				login = http.NotFoundHandler()
			}
			h, err := z.New(p, login)
			check(t, err)
			return h
		}
		base := s.NewStorage(s.NewUserStore(issuer))
		store, err := z.NewStorage(base, deps.authority(t, issuer), deps.HTTP.Browser)
		check(t, err)
		m := read(t, wrap(store))
		codeOnly(t, m)
		if !slices.Equal(m.ScopesSupported, []string{"openid", "orders.read"}) || m.TokenEndpoint != issuer+"/tenant/token" {
			t.Errorf("unexpected scopes or route: %v %s", m.ScopesSupported, m.TokenEndpoint)
		}
		native := read(t, wrap(base))
		if !slices.Equal(native.ScopesSupported, []string{"openid", "offline_access", "orders.read"}) ||
			!slices.Contains(native.GrantTypesSupported, oidc.GrantTypeRefreshToken) || !native.BackChannelLogoutSupported || !native.RequestParameterSupported {
			t.Error("native OP configuration was changed")
		}
	})
}
