package authzly

import (
	"encoding/json"
	"testing"

	ax "github.com/apus-run/authxly"
	z "github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/core/policy"
)

func TestPolicyAllowAndDeny(t *testing.T) {
	eng, err := z.NewEngine()
	if err != nil {
		t.Fatal(err)
	}
	var set policy.Set
	raw := `{"resources":[{"kind":"scope","actions":["delegate"]}],"policies":[{"id":"web","enabled":true,"effect":"allow","subjects":[{"kind":"user","id":"alice"}],"resources":[{"kind":"scope","id":"web-openid"},{"kind":"scope","id":"web-profile"}],"actions":["delegate"]}]}`
	if err := json.Unmarshal([]byte(raw), &set); err != nil {
		t.Fatal(err)
	}
	if err := eng.ReplacePolicySet("tenant", set); err != nil {
		t.Fatal(err)
	}

	p := &Policy{
		Engine:           eng,
		Tenant:           "tenant",
		AllowedAudiences: []string{"api"},
	}

	// All requested scopes allowed.
	ok, err := p.Allow(t.Context(), ax.Access{Subject: "alice", ClientID: "web", Audience: "api", Scopes: []string{"openid", "profile"}})
	if err != nil || !ok {
		t.Fatalf("expected allow, got ok=%v err=%v", ok, err)
	}

	// A10: Partial scope allowed -> overall request denied (false, nil).
	ok, err = p.Allow(t.Context(), ax.Access{Subject: "alice", ClientID: "web", Audience: "api", Scopes: []string{"openid", "admin"}})
	if err != nil || ok {
		t.Fatalf("expected deny (false, nil) for disallowed scope, got ok=%v err=%v", ok, err)
	}

	// Wrong audience -> denied (false, nil).
	ok, err = p.Allow(t.Context(), ax.Access{Subject: "alice", ClientID: "web", Audience: "other", Scopes: []string{"openid"}})
	if err != nil || ok {
		t.Fatalf("expected deny for wrong audience, got ok=%v err=%v", ok, err)
	}

	// A11: Nil engine -> operational error, not silent deny or allow.
	broken := &Policy{Tenant: "tenant"}
	if _, err := broken.Allow(t.Context(), ax.Access{Subject: "alice", ClientID: "web", Audience: "api", Scopes: []string{"openid"}}); err == nil {
		t.Fatal("expected error when engine is nil")
	}
}
