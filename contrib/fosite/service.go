package fosite

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/check"
	"github.com/apus-run/authxly/internal/endpoints"
)

// NewService serves client_credentials only. Supply an issuer, audience,
// confidential clients, Store and AllowService. Dynamic clients also require
// ClientRegistry. ResourceAuth enables introspection and revocation.
// No browser routes, redirects, host sessions or signing keys are required.
func NewService(c Config, h Dependencies, layers ...ax.EndpointMiddleware) (http.Handler, error) {
	switch {
	case check.Nil(h.Store):
		return nil, fmt.Errorf("fosite: missing Store")
	case h.Tokens.AllowService == nil:
		return nil, fmt.Errorf("fosite: missing AllowService")
	case !reflect.ValueOf(h.Browser).IsZero() || h.Tokens.Refresh != nil || h.Claims != nil || h.KeySet != nil || c.Secret != "" || len(c.Key) != 0 || len(c.VerificationKeys) != 0:
		return nil, fmt.Errorf("fosite: NewService cannot enable browser, signing or refresh features")
	case h.Extensions != (ax.Extensions{DPoP: h.Extensions.DPoP}):
		return nil, fmt.Errorf("fosite: NewService supports only client_credentials")
	}
	c.serviceOnly = true
	if err := c.prepareClients(&h); err != nil {
		return nil, err
	}
	mux := new(endpoints.Router)
	metadata := c.mountOAuth(mux, ax.Ledger{Store: h.Store, Issuer: c.Issuer, Registry: h.ClientRegistry}, h)
	metadata["response_types_supported"] = []string{}
	mux.HandleFunc(ax.EndpointDiscovery, "GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		jsonout(w, metadata)
	})
	return mux.Handler(nil, layers...)
}

func (c Config) issueServiceToken(w http.ResponseWriter, r *http.Request, db ax.Ledger, h Dependencies, v url.Values) {
	reject := oauthErrorWriter(w)
	if v.Has("client_secret") {
		reject(401, "invalid_client")
		return
	}
	entry, status, code := c.basicClient(r)
	if status != 0 {
		reject(status, code)
		return
	}
	if !slices.Contains(entry.GrantTypes, ax.GrantTypeClientCredentials) || !slices.Contains(entry.Audiences, c.Audience) {
		reject(400, "unauthorized_client")
		return
	}
	for k, vals := range v {
		if len(vals) != 1 || (k != "grant_type" && k != "scope") {
			reject(400, "invalid_request")
			return
		}
	}
	scopes := requestedScopes(v.Get("scope"), entry.Scopes)
	if scopes == nil {
		reject(400, "invalid_scope")
		return
	}
	for _, sc := range scopes {
		switch sc {
		case "openid", "profile", "email":
			reject(400, "invalid_scope")
			return
		}
	}
	if err := c.consumeProof(r, db, h); err != nil {
		rejectGrant(w, err, "invalid_dpop_proof")
		return
	}
	svc := ax.ServiceIdentity{ClientID: entry.ID, Audience: c.Audience, Scopes: scopes}
	if err := h.AllowMachine(r.Context(), svc); err != nil {
		rejectGrant(w, err, "access_denied")
		return
	}
	const ttl = 10 * time.Minute
	tok := random()
	issued, err := db.PublishService(r.Context(), ax.ServiceIssue{ClientRevision: entry.Revision, AccessHash: digest(tok), Identity: svc, TTL: ttl})
	if err != nil {
		rejectGrant(w, err, "invalid_grant")
		return
	}
	if !issued {
		reject(400, "invalid_grant")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": tok,
		"token_type":   "Bearer",
		"expires_in":   int64(ttl / time.Second),
		"scope":        strings.Join(scopes, " "),
	})
}
