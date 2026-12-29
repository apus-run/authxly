package providercheck_test

import (
	ax "github.com/apus-run/authxly"

	"context"
	"encoding/json"
	"errors"
	n "github.com/apus-run/authnly/core"
	"github.com/apus-run/authnly/storage/memory"

	"crypto/rand"
	z "github.com/apus-run/authzly/core"
	"github.com/apus-run/authzly/core/policy"
	"net/http"
	"sync"
	"time"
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
		return ax.Identity{Subject: id.LoginID, SessionRef: meta.Ref, AuthTime: meta.At}, nil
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
			req = append(req, z.NewRequest("tenant", z.Subject{Kind: "user", ID: a.Subject}, z.Resource{Kind: "scope", ID: a.ClientID + "-" + s}, "delegate"))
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
	v := n.TokenValue(rand.Text())
	ref := rand.Text()
	data, _ := json.Marshal(map[string]any{"Ref": ref, "At": time.Now().UTC().Truncate(time.Second)})
	_, err := h.manager.Login(context.Background(), "alice", v, n.WithMetadata(data))
	must(err)
	h.tokens.Store(ref, v)
	return v
}
func (h *host) Active(ctx context.Context, ref, sub string) (bool, error) {
	raw, ok := h.tokens.Load(ref)
	if !ok {
		return false, nil
	}
	s, e := h.manager.GetTokenState(ctx, raw.(n.TokenValue))
	if errors.Is(e, n.ErrTokenNotFound) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	var md struct{ Ref string }
	if e = json.Unmarshal(s.Metadata, &md); e != nil {
		return false, e
	}
	return md.Ref == ref && s.Kind == n.TokenKindAccess && s.LoginID == sub, nil
}

func must(e error) {
	if e != nil {
		panic(e)
	}
}
