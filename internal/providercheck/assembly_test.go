package providercheck_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	s "github.com/zitadel/oidc/v3/example/server/storage"
	"github.com/zitadel/oidc/v3/pkg/op"

	ax "github.com/apus-run/authxly"
	f "github.com/apus-run/authxly/contrib/fosite"
	z "github.com/apus-run/authxly/contrib/zitadel"
	"github.com/apus-run/authxly/storage/memory"
)

func TestAssembly(t *testing.T) {
	const issuer = "https://op.example"
	const marker = "test-input-do-not-echo-1234567890123456789"
	host := makeHost()
	var st *memory.Store
	var login ax.CurrentFunc
	var policy ax.PolicyFunc
	var status *structStatus
	base := s.NewStorageWithClients(s.NewUserStore(issuer), map[string]*s.Client{})
	for _, field := range []string{"Store", "Login", "Status", "Policy"} {
		d := ax.Dependencies{
			Store: memory.New(),
			Browser: ax.Browser{
				Login:  host.login,
				Policy: host.policy,
				Status: host,
				UI:     testUI(nil),
			},
		}
		switch field {
		case "Store":
			d.Store = st
		case "Login":
			d.Browser.Login = login
		case "Status":
			d.Browser.Status = status
		case "Policy":
			d.Browser.Policy = policy
		}
		_, e1 := f.New(f.Config{Issuer: issuer, Audience: "api", Secret: marker}, d)
		_, e2 := z.NewStorage(base, d, "api")
		for _, e := range []error{e1, e2} {
			if e == nil || !strings.Contains(e.Error(), field) || strings.Contains(e.Error(), marker) {
				t.Fatalf("invalid diagnostic for %s", field)
			}
		}
	}
	var native *op.Provider
	if _, err := z.New(native, http.NotFoundHandler()); err == nil {
		t.Fatal("nil OP")
	}
}

type structStatus struct{ ax.SessionStatus }

func TestNamedEndpoints(t *testing.T) {
	const issuer = "https://op.example"
	host := makeHost()
	for _, engine := range []string{"fosite", "zitadel"} {
		t.Run(engine, func(t *testing.T) {
			deps := ax.Dependencies{
				Store:          memory.New(),
				ClientRegistry: testClients(t, strings.Repeat("s", 32)),
				Browser:        ax.Browser{Login: host.login, Status: host, Policy: host.policy, UI: testUI(nil), EndSession: func(context.Context, string) error { return nil }},
				Tokens:         ax.Tokens{ResourceAuth: resource},
			}
			if engine == "fosite" {
				deps.Extensions = ax.Extensions{Device: &ax.DeviceConfig{VerificationURI: issuer + "/verify"}, PAR: &ax.PARConfig{}}
			}
			mounted := map[ax.Endpoint]int{}
			layer := func(name ax.Endpoint, _ http.Handler) http.Handler {
				mounted[name]++
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Add("X-Endpoint", string(name))
					w.WriteHeader(204)
				})
			}
			h := build(t, engine, issuer, "", deps, layer)
			routes := map[ax.Endpoint]string{
				ax.EndpointDiscovery: "/.well-known/openid-configuration", ax.EndpointAuthorize: "/authorize",
				ax.EndpointToken: "/token", ax.EndpointJWKS: "/jwks", ax.EndpointUserInfo: "/userinfo",
				ax.EndpointInteraction: "/choose", ax.EndpointResume: "/interaction/resume", ax.EndpointLogout: "/logout", ax.EndpointIntrospect: "/introspect", ax.EndpointRevoke: "/revoke",
			}
			if engine == "fosite" {
				routes[ax.EndpointDevice] = "/device/authorize"
				routes[ax.EndpointPAR] = "/par"
			} else {
				routes[ax.EndpointAuthorize] = "/login2"
				routes[ax.EndpointCallback] = "/login2/callback"
				routes[ax.EndpointToken] = "/tenant/exchange"
				routes[ax.EndpointJWKS] = "/tenant/keys"
				routes[ax.EndpointUserInfo] = op.DefaultEndpoints.Userinfo.Relative()
				routes[ax.EndpointIntrospect] = op.DefaultEndpoints.Introspection.Relative()
				routes[ax.EndpointRevoke] = op.DefaultEndpoints.Revocation.Relative()
				routes[ax.EndpointLogout] = op.DefaultEndpoints.EndSession.Relative()
			}
			if len(mounted) != len(routes) {
				t.Fatalf("mounted %v", mounted)
			}
			for name, p := range routes {
				method := "GET"
				switch name {
				case ax.EndpointToken, ax.EndpointDevice, ax.EndpointPAR, ax.EndpointRevoke, ax.EndpointIntrospect:
					method = "POST"
				}
				for range 2 {
					w := httptest.NewRecorder()
					h.ServeHTTP(w, httptest.NewRequest(method, issuer+p, nil))
					if mounted[name] != 1 || w.Code != 204 || w.Header().Get("X-Endpoint") != string(name) {
						t.Errorf("%s %s: mounted %d, response %d %s", name, p, mounted[name], w.Code, w.Header().Get("X-Endpoint"))
					}
				}
			}
		})
	}
}

func TestAssemblyRejectsUnsupportedFeatures(t *testing.T) {
	const issuer = "https://op.example"
	host := makeHost()
	deps := ax.Dependencies{
		Store: memory.New(), ClientRegistry: testClients(t, strings.Repeat("s", 32)),
		Browser: ax.Browser{Login: host.login, Status: host, Policy: host.policy, UI: testUI(nil)},
	}
	base := s.NewStorage(s.NewUserStore(issuer))
	for _, bad := range []func(*ax.Dependencies){
		func(d *ax.Dependencies) { d.Browser.ConsentTTL = -1 },
		func(d *ax.Dependencies) { d.Browser.ConsentTTL = 1 },
		func(d *ax.Dependencies) {
			d.Browser.Logout = func(http.ResponseWriter, *http.Request, ax.LogoutConfirmation) {}
		},
		func(d *ax.Dependencies) { d.Claims = ax.ReadProfile(nil) },
	} {
		d := deps
		bad(&d)
		if _, err := z.NewStorage(base, d, "api"); err == nil {
			t.Fatal("accepted incomplete browser configuration")
		}
		if _, err := f.New(f.Config{Issuer: issuer, Audience: "api", Secret: strings.Repeat("s", 32)}, d); err == nil || !strings.Contains(err.Error(), "authxly:") {
			t.Fatalf("expected validation before signing key setup, got %v", err)
		}
	}
	for _, bad := range []func(*ax.Dependencies){
		func(d *ax.Dependencies) { d.Tokens.Refresh = &ax.RefreshConfig{} },
		func(d *ax.Dependencies) {
			d.Tokens.AllowService = func(context.Context, ax.ServiceIdentity) (bool, error) { return true, nil }
		},
		func(d *ax.Dependencies) { d.Extensions.PAR = &ax.PARConfig{} },
	} {
		d := deps
		bad(&d)
		if _, err := z.NewStorage(base, d, "api"); err == nil {
			t.Fatal("accepted unsupported service configuration")
		}
	}
}
