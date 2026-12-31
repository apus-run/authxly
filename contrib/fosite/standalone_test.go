//go:build standalone

package fosite

import (
	"context"
	"net/http"
	"sync"
	"time"

	ax "github.com/apus-run/authxly"
)

const mode = "custom host without Gala/Authnly/Authzly"

type host struct {
	login           ax.Current
	policy          ax.Policy
	byCookie, byRef sync.Map
}

func makeHost() *host {
	h := new(host)
	h.login = ax.CurrentFunc(func(r *http.Request) (ax.Identity, error) {
		c, e := r.Cookie("op")
		if e != nil {
			return ax.Identity{}, e
		}
		v, ok := h.byCookie.Load(c.Value)
		if !ok {
			return ax.Identity{}, ax.ErrDenied
		}
		return v.(ax.Identity), nil
	})
	h.policy = ax.PolicyFunc(func(ctx context.Context, a ax.Access) (bool, error) {
		if a.Subject != "alice" || a.Audience != "api" || (a.ClientID != "web" && a.ClientID != "sign") {
			return false, nil
		}
		for _, s := range a.Scopes {
			if s != "openid" && s != "profile" && !(s == "read" && a.ClientID == "web") {
				return false, nil
			}
		}
		return len(a.Scopes) > 0, ctx.Err()
	})
	return h
}
func (h *host) issue() string {
	token := random()
	id := ax.Identity{Subject: "alice", SessionRef: ax.SessionRef(random()), AuthTime: time.Now().UTC().Truncate(time.Second)}
	h.byCookie.Store(token, id)
	h.byRef.Store(id.SessionRef, token)
	return token
}
func (h *host) Active(ctx context.Context, ref ax.SessionRef, sub ax.SubjectID) (bool, error) {
	token, ok := h.byRef.Load(ref)
	if !ok {
		return false, nil
	}
	v, ok := h.byCookie.Load(token)
	return ok && v.(ax.Identity).Subject == sub, ctx.Err()
}
func (h *host) logout(ctx context.Context, ref string) error {
	token, ok := h.byRef.LoadAndDelete(ax.SessionRef(ref))
	if !ok {
		return ax.ErrDenied
	}
	h.byCookie.Delete(token)
	return ctx.Err()
}
