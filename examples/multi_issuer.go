package consumer

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	ax "github.com/apus-run/authxly"
)

// IssuerRouter dispatches requests across multiple isolated issuers hosted in
// the same Go process. Routing uses only the configured HTTPS issuer host (never
// unverified query parameters or forwarded headers) and pairs each issuer with
// its own authxly.Namespace(sharedStore, issuer) storage partition.
type IssuerRouter struct {
	byHost map[string]http.Handler
}

// NewIssuerRouter registers one handler per fixed HTTPS issuer origin.
// Duplicate hosts or non-origin issuers are rejected at assembly time.
func NewIssuerRouter(issuers map[string]http.Handler) (*IssuerRouter, error) {
	if len(issuers) == 0 {
		return nil, fmt.Errorf("consumer: at least one issuer is required")
	}
	byHost := make(map[string]http.Handler, len(issuers))
	for issuer, h := range issuers {
		if h == nil {
			return nil, fmt.Errorf("consumer: nil handler for issuer %q", issuer)
		}
		u, err := url.Parse(issuer)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || issuer != "https://"+u.Host {
			return nil, fmt.Errorf("consumer: issuer %q must be a fixed HTTPS origin", issuer)
		}
		host := strings.ToLower(u.Host)
		if _, dup := byHost[host]; dup {
			return nil, fmt.Errorf("consumer: duplicate issuer host %q", host)
		}
		byHost[host] = h
	}
	return &IssuerRouter{byHost: byHost}, nil
}

// ServeHTTP routes strictly by the request's Host header against the static
// issuer map; unknown hosts fail closed with 404.
func (ir *IssuerRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h, ok := ir.byHost[strings.ToLower(r.Host)]
	if !ok {
		http.NotFound(w, r)
		return
	}
	h.ServeHTTP(w, r)
}

// TenantStore returns an isolated store partition for a single (issuer, tenant)
// pair on top of a shared physical Store.
func TenantStore(shared ax.Store, issuer, tenant string) ax.Store {
	return ax.Namespace(ax.Namespace(shared, issuer), tenant)
}
