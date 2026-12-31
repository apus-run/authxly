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
		d := setup{
			Config: ax.Config{Store: memory.New(), Policy: host.policy, Status: host},
			HTTP:   f.Config{Browser: ax.Browser{Login: host.login, UI: testUI(nil)}},
		}
		switch field {
		case "Store":
			d.Store = st
		case "Login":
			d.HTTP.Browser.Login = login
		case "Status":
			d.Status = status
		case "Policy":
			d.Policy = policy
		}
		e1, e2 := assemblyErrors(base, issuer, marker, d)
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
			deps := setup{
				Config: ax.Config{
					Store:   memory.New(),
					Clients: testClients(t, strings.Repeat("s", 32)),
					Status:  host,
					Policy:  host.policy,
					Tokens:  ax.Tokens{ResourceAuth: resource},
				},
				HTTP: f.Config{Browser: ax.Browser{Login: host.login, UI: testUI(nil), EndSession: func(context.Context, ax.SessionRef) error { return nil }}},
			}
			if engine == "fosite" {
				deps.HTTP.Device = &ax.DeviceConfig{VerificationURI: issuer + "/verify"}
				deps.HTTP.PAR = &ax.PARConfig{}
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
				ax.EndpointDiscovery:   "/.well-known/openid-configuration",
				ax.EndpointAuthorize:   "/authorize",
				ax.EndpointToken:       "/token",
				ax.EndpointJWKS:        "/jwks",
				ax.EndpointUserInfo:    "/userinfo",
				ax.EndpointInteraction: "/choose",
				ax.EndpointResume:      "/interaction/resume",
				ax.EndpointLogout:      "/logout",
				ax.EndpointIntrospect:  "/introspect",
				ax.EndpointRevoke:      "/revoke",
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
	deps := setup{
		Config: ax.Config{Store: memory.New(), Clients: testClients(t, strings.Repeat("s", 32)), Status: host, Policy: host.policy},
		HTTP:   f.Config{Browser: ax.Browser{Login: host.login, UI: testUI(nil)}},
	}
	base := s.NewStorage(s.NewUserStore(issuer))
	for _, bad := range []func(*setup){
		func(d *setup) { d.ConsentTTL = -1 },
		func(d *setup) { d.ConsentTTL = 1 },
		func(d *setup) {
			d.HTTP.Browser.Logout = func(http.ResponseWriter, *http.Request, ax.LogoutConfirmation) {}
		},
		func(d *setup) { d.Claims = ax.ReadProfile(nil) },
	} {
		d := deps
		bad(&d)
		if _, err := assemblyErrors(base, issuer, strings.Repeat("s", 32), d); err == nil {
			t.Fatal("accepted incomplete browser configuration")
		}
		if err, _ := assemblyErrors(base, issuer, strings.Repeat("s", 32), d); err == nil || !strings.Contains(err.Error(), "authxly:") {
			t.Fatalf("expected validation before signing key setup, got %v", err)
		}
	}
	for _, bad := range []func(*setup){
		func(d *setup) { d.Tokens.Refresh = &ax.RefreshConfig{} },
		func(d *setup) {
			d.Tokens.AllowService = func(context.Context, ax.ServiceIdentity) (bool, error) { return true, nil }
		},
	} {
		d := deps
		bad(&d)
		if _, err := assemblyErrors(base, issuer, strings.Repeat("s", 32), d); err == nil {
			t.Fatal("accepted unsupported service configuration")
		}
	}
}

func assemblyErrors(base op.Storage, issuer, secret string, d setup) (error, error) {
	d.Issuer = issuer
	d.Audience = "api"
	d.HTTP.Secret = secret
	a, err := ax.New(d.Config)
	if err != nil {
		return err, err
	}
	_, e1 := f.New(a, d.HTTP)
	_, e2 := z.NewStorage(base, a, d.HTTP.Browser)
	return e1, e2
}
