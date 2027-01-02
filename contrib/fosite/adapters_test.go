//go:build !standalone

package fosite

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	n "github.com/apus-run/authnly/core"
	gn "github.com/apus-run/gala/components/authn"
	mem "github.com/apus-run/gala/components/authn/store/memory"
	gz "github.com/apus-run/gala/components/authz"
	gt "github.com/apus-run/gala/components/token"
	sa "github.com/casbin/casbin/v3/persist/string-adapter"

	ax "github.com/apus-run/authxly"
)

func TestRotation(t *testing.T) {
	ctx := context.Background()
	h := makeHost()
	fresh := func() n.TokenValue { return n.TokenValue(random()) }
	a, r, b, r2 := fresh(), fresh(), fresh(), fresh()
	ref := random()
	data, e := json.Marshal(map[string]any{"Ref": ref, "At": time.Now().UTC().Truncate(time.Second)})
	must(e)
	_, e = h.manager.LoginWithRefresh(ctx, "alice", a, r, n.WithDevice("A"), n.WithMetadata(data))
	must(e)
	other := h.issue()
	_, e = h.manager.Refresh(ctx, r, b, n.WithNextRefreshToken(r2))
	must(e)
	s, e := h.manager.GetTokenState(ctx, b)
	must(e)
	if string(s.Metadata) != string(data) {
		t.Fatal("lost original identity binding")
	}
	if _, e = h.manager.GetTokenState(ctx, a); e == nil {
		t.Fatal("old generation")
	}
	h.tokens.Store(ref, b)
	ok, e := h.Active(ctx, ax.SessionRef(ref), "alice")
	must(e)
	if !ok {
		t.Fatal("inactive")
	}
	must(h.logout(ctx, ref))
	if _, e = h.manager.GetTokenState(ctx, b); e == nil {
		t.Fatal("A after logout")
	}
	if _, e = h.manager.Refresh(ctx, r2, fresh(), n.WithNextRefreshToken(fresh())); e == nil {
		t.Fatal("A refresh after logout")
	}
	_, e = h.manager.GetTokenState(ctx, other)
	must(e)
}
func TestGalaSession(t *testing.T) {
	ctx := context.Background()
	s, e := gn.NewSessionAuth(mem.NewStore(), gn.WithJWTOptions(gt.WithSecretKey(random())))
	must(e)
	a, e := s.Issue(ctx, "alice")
	must(e)
	b, e := s.Issue(ctx, "alice")
	must(e)
	first, e := s.ParseAccess(ctx, a.AccessToken)
	must(e)
	v, e := s.Refresh(ctx, a.RefreshToken)
	must(e)
	next, e := s.ParseAccess(ctx, v.AccessToken)
	must(e)
	if first.SessionID != next.SessionID || first.Generation == next.Generation || first.LoginAt != next.LoginAt {
		t.Fatal("rotation")
	}
	if _, e = s.ParseAccess(ctx, a.AccessToken); e == nil {
		t.Fatal("stale generation")
	}
	must(s.Logout(ctx, v.AccessToken))
	if _, e = s.ParseAccess(ctx, v.AccessToken); e == nil {
		t.Fatal("session active")
	}
	_, e = s.ParseAccess(ctx, b.AccessToken)
	must(e)
}
func TestGalaCasbinPolicy(t *testing.T) {
	path := t.TempDir() + "/model.conf"
	must(os.WriteFile(path, []byte(`[request_definition]
r = sub, client, aud, scope
[policy_definition]
p = sub, client, aud, scope
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = r.sub == p.sub && r.client == p.client && r.aud == p.aud && r.scope == p.scope
`), 0600))
	e, err := gz.New(gz.WithModelFilePath(path), gz.WithPolicyAdapter(sa.NewAdapter("p, alice, web, api, read")))
	must(err)
	pol := ax.PolicyFunc(func(ctx context.Context, a ax.Access) (bool, error) {
		var rows [][]any
		for _, s := range a.Scopes {
			rows = append(rows, []any{string(a.Subject), string(a.ClientID), a.Audience, s})
		}
		ds, err := e.BatchEnforce(rows)
		if err != nil || len(ds) != len(rows) || len(ds) == 0 {
			return false, err
		}
		for _, d := range ds {
			if !d {
				return false, nil
			}
		}
		return true, ctx.Err()
	})
	a := ax.Access{Subject: "alice", ClientID: "web", Audience: "api", Scopes: []string{"read"}}
	must(ax.Check(context.Background(), pol, a))
	a.Scopes = append(a.Scopes, "write")
	if ax.Check(context.Background(), pol, a) == nil {
		t.Fatal("mixed permissions")
	}
}
