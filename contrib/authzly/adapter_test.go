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
	decision, err := p.Decide(t.Context(), ax.Access{Subject: "alice", ClientID: "web", Audience: "api", Scopes: []string{"openid", "profile"}})
	if err != nil || len(decision.Scopes) != 2 {
		t.Fatalf("expected allow, got decision=%v err=%v", decision, err)
	}

	// A10: Only allowed scopes can be offered.
	decision, err = p.Decide(t.Context(), ax.Access{Subject: "alice", ClientID: "web", Audience: "api", Scopes: []string{"openid", "admin"}})
	if err != nil || len(decision.Scopes) != 1 || decision.Scopes[0] != "openid" {
		t.Fatalf("expected only openid, got decision=%v err=%v", decision, err)
	}

	// Wrong audience denies all scopes.
	decision, err = p.Decide(t.Context(), ax.Access{Subject: "alice", ClientID: "web", Audience: "other", Scopes: []string{"openid"}})
	if err != nil || len(decision.Scopes) != 0 {
		t.Fatalf("expected deny for wrong audience, got decision=%v err=%v", decision, err)
	}

	// A11: Nil engine -> operational error, not silent deny or allow.
	broken := &Policy{Tenant: "tenant"}
	if _, err := broken.Decide(t.Context(), ax.Access{Subject: "alice", ClientID: "web", Audience: "api", Scopes: []string{"openid"}}); err == nil {
		t.Fatal("expected error when engine is nil")
	}
}
