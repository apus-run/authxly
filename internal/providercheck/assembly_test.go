package providercheck_test

import (
	"net/http"
	"strings"
	"testing"

	ax "github.com/apus-run/authxly"
	f "github.com/apus-run/authxly/contrib/fosite"
	z "github.com/apus-run/authxly/contrib/zitadel"
	"github.com/apus-run/authxly/storage/memory"
	s "github.com/zitadel/oidc/v3/example/server/storage"
	"github.com/zitadel/oidc/v3/pkg/op"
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
		d := ax.Dependencies{Store: memory.New(), Login: host.login, Policy: host.policy, Status: host, Consent: func(http.ResponseWriter, *http.Request, ax.Consent) {}}
		switch field {
		case "Store":
			d.Store = st
		case "Login":
			d.Login = login
		case "Status":
			d.Status = status
		case "Policy":
			d.Policy = policy
		}
		_, e1 := f.New(f.Config{Issuer: issuer, Audience: "api", Secret: marker, Clients: []f.Client{{ID: "demo"}}}, d)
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
