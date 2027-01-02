package consumer

import (
	"fmt"
	"net/http"
	"path"
	"strings"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/kv"
)

// IssuerRouter dispatches on configured HTTPS hosts and complete path
// segments. A handler receives the original path, including its issuer prefix.
type IssuerRouter struct {
	byHost map[string]map[string]http.Handler
}

func issuerHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(host), ":443")
}

func NewIssuerRouter(issuers map[string]http.Handler) (*IssuerRouter, error) {
	if len(issuers) == 0 {
		return nil, fmt.Errorf("consumer: missing issuers")
	}
	byHost := make(map[string]map[string]http.Handler)
	for raw, h := range issuers {
		u, err := ax.ParseIssuer(raw)
		if err != nil || h == nil {
			return nil, fmt.Errorf("consumer: invalid issuer or handler")
		}
		host := issuerHost(u.Host)
		if byHost[host] == nil {
			byHost[host] = make(map[string]http.Handler)
		}
		if byHost[host][u.Path] != nil {
			return nil, fmt.Errorf("consumer: duplicate issuer")
		}
		byHost[host][u.Path] = h
	}
	return &IssuerRouter{byHost}, nil
}

func (ir *IssuerRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	routes := ir.byHost[issuerHost(r.Host)]
	p := r.URL.Path
	if routes == nil || r.URL.RawPath != "" || path.Clean(p) != p || strings.Contains(p, "\\") {
		http.NotFound(w, r)
		return
	}
	var h http.Handler
	if base, ok := strings.CutPrefix(p, "/.well-known/oauth-authorization-server"); ok {
		h = routes[base]
	} else {
		// A more specific tenant takes priority over a shared host root.
		for i := strings.LastIndexByte(p, '/'); i >= 0; i = strings.LastIndexByte(p[:i], '/') {
			if h = routes[p[:i]]; h != nil {
				break
			}
		}
	}
	if h == nil {
		http.NotFound(w, r)
		return
	}
	h.ServeHTTP(w, r)
}

// TenantStore returns an isolated store partition for a single (issuer, tenant)
// pair on top of a shared physical Store.
func TenantStore(shared kv.Source, issuer, tenant string) ax.Store {
	return kv.Namespace(kv.Namespace(shared, issuer), tenant)
}
