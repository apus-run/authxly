//go:build !standalone

package fosite

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	n "github.com/apus-run/authnly/core"
	"github.com/apus-run/authnly/storage/memory"
	z "github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/core/policy"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/protocol"
)

type host struct {
	manager *n.Manager
	login   ax.Current
	policy  ax.Policy
	engine  *z.Engine
	tokens  sync.Map
}

func makeHost() *host {
	m := n.NewManager(memory.NewStore())
	e, err := z.NewEngine()
	must(err)
	var set policy.Set
	must(json.Unmarshal([]byte(`{"resources":[{"kind":"scope","actions":["delegate"]}],"policies":[{"id":"web","enabled":true,"effect":"allow","subjects":[{"kind":"user","id":"alice"}],"resources":[{"kind":"scope","id":"web-openid"},{"kind":"scope","id":"web-profile"},{"kind":"scope","id":"web-read"},{"kind":"scope","id":"sign-openid"},{"kind":"scope","id":"sign-profile"}],"actions":["delegate"]}]}`), &set))
	must(e.ReplacePolicySet("tenant", set))
	h := &host{manager: m, engine: e}
	h.login = ax.CurrentFunc(func(r *http.Request) (ax.Identity, error) {
		cookie, err := r.Cookie("op")
		if err != nil {
			return ax.Identity{}, err
		}
		info, err := m.GetTokenState(r.Context(), n.TokenValue(cookie.Value))
		if err != nil {
			return ax.Identity{}, err
		}
		if info.Kind != n.TokenKindAccess {
			return ax.Identity{}, ax.ErrDenied
		}
		id, ok := n.AuthFromContext(n.WithAuth(r.Context(), n.NewAuthContext(info)))
		if !ok {
			return ax.Identity{}, ax.ErrDenied
		}
		var meta struct {
			Ref string
			At  time.Time
		}
		if json.Unmarshal(id.Metadata, &meta) != nil || meta.Ref == "" || meta.At.IsZero() {
			return ax.Identity{}, ax.ErrDenied
		}
		return ax.Identity{Subject: ax.SubjectID(id.LoginID), SessionRef: ax.SessionRef(meta.Ref), AuthTime: meta.At}, nil
	})
	h.policy = ax.PolicyFunc(func(ctx context.Context, a ax.Access) (bool, error) {
		if (a.ClientID != "web" && a.ClientID != "sign") || a.Audience != "api" {
			return false, nil
		}
		var req []z.Request
		for _, s := range a.Scopes {
			if s == "" {
				return false, nil
			}
			req = append(req, z.NewRequest("tenant", z.Subject{Kind: "user", ID: string(a.Subject)}, z.Resource{Kind: "scope", ID: string(a.ClientID) + "-" + s}, "delegate"))
		}
		ds, err := e.BatchCheck(ctx, req)
		if err != nil {
			return false, err
		}
		if len(ds) != len(req) || len(ds) == 0 {
			return false, errors.New("decision count")
		}
		for _, d := range ds {
			if !d.Allowed {
				return false, nil
			}
		}
		return true, nil
	})
	return h
}
func (h *host) issue() n.TokenValue {
	v := n.TokenValue(random())
	ref := random()
	data, _ := json.Marshal(map[string]any{"Ref": ref, "At": time.Now().UTC().Truncate(time.Second)})
	_, err := h.manager.Login(context.Background(), "alice", v, n.WithMetadata(data))
	must(err)
	h.tokens.Store(ref, v)
	return v
}
func TestHost(t *testing.T) {
	h := makeHost()
	ctx := context.Background()
	a := ax.Access{Subject: "alice", ClientID: "web", Audience: "api", Scopes: []string{"openid", "profile"}}
	must(ax.Check(ctx, h.policy, a))
	for _, s := range [][]string{nil, {"openid", "other"}} {
		a.Scopes = s
		if ax.Check(ctx, h.policy, a) == nil {
			t.Fatal("unexpected allow")
		}
	}
	a.Scopes = []string{"profile"}
	a.Subject = "bob"
	if ax.Check(ctx, h.policy, a) == nil {
		t.Fatal("wrong user")
	}
	x, y := h.issue(), h.issue()
	must(h.manager.Logout(ctx, x))
	if _, err := h.manager.GetTokenState(ctx, x); err == nil {
		t.Fatal("logout")
	}
	_, err := h.manager.GetTokenState(ctx, y)
	must(err)
}
func (h *host) Active(ctx context.Context, ref ax.SessionRef, sub ax.SubjectID) (bool, error) {
	raw, ok := h.tokens.Load(string(ref))
	if !ok {
		return false, nil
	}
	s, e := h.manager.GetTokenState(ctx, raw.(n.TokenValue))
	if e != nil {
		return false, e
	}
	var md struct{ Ref string }
	if e = json.Unmarshal(s.Metadata, &md); e != nil {
		return false, e
	}
	return md.Ref == string(ref) && s.Kind == n.TokenKindAccess && s.LoginID == string(sub), nil
}
func TestPolicyChange(t *testing.T) {
	h := makeHost()
	token := h.issue()
	r, _ := http.NewRequest("GET", "https://example.org", nil)
	r.AddCookie(&http.Cookie{Name: "op", Value: string(token)})
	id, e := h.login.Current(r)
	must(e)
	a := ax.Access{Subject: id.Subject, ClientID: "web", Audience: "api", Scopes: []string{"openid"}}
	h.issue()
	d := protocol.Host{
		Browser: protocol.Browser{
			Login:  h.login,
			Status: h,
			Policy: h.policy,
		},
	}
	must(d.Bound(r.Context(), string(id.SessionRef), a))
	if d.Bound(r.Context(), "different", a) == nil {
		t.Fatal("session binding lost")
	}
	must(h.engine.ReplacePolicySet("tenant", policy.Set{}))
	if d.Bound(r.Context(), string(id.SessionRef), a) == nil {
		t.Fatal("stale permission")
	}
}

const mode = "Authnly + Authzly"

func (h *host) logout(ctx context.Context, ref string) error {
	v, ok := h.tokens.Load(string(ref))
	if !ok {
		return ax.ErrDenied
	}
	if e := h.manager.Logout(ctx, v.(n.TokenValue)); e != nil {
		return e
	}
	h.tokens.Delete(ref)
	return nil
}
