package fosite

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/check"
	"github.com/apus-run/authxly/internal/endpoints"
	"github.com/apus-run/authxly/internal/protocol"
)

// ServiceConfig contains only the inputs for client_credentials.
// Clients defaults to the local registry. Store and Allow are required.
type ServiceConfig struct {
	Issuer       string
	Audience     string
	Clients      ax.ClientRegistry
	Store        ax.Store
	Allow        ax.AllowService
	ResourceAuth ax.ResourceAuth
	DPoP         *ax.DPoPConfig
	// Resources adds absolute, fragment-free resource URIs to Audience.
	Resources []string
}

// NewService serves client_credentials, OAuth metadata and optional resource
// endpoints. It needs no interactive UI, host session or signing key.
func NewService(cfg ServiceConfig, layers ...ax.EndpointMiddleware) (http.Handler, error) {
	if check.Nil(cfg.Store) || cfg.Allow == nil {
		return nil, fmt.Errorf("fosite: service requires Store and Allow: %w", ax.ErrInvalid)
	}
	for _, target := range cfg.Resources {
		if !check.Resource(target) {
			return nil, fmt.Errorf("fosite: invalid resource URI: %w", ax.ErrInvalid)
		}
	}
	c := providerConfig{Issuer: cfg.Issuer, Audience: cfg.Audience, serviceOnly: true}
	h := protocol.Host{
		Issuer:         c.Issuer,
		Audience:       c.Audience,
		Resources:      slices.Clone(cfg.Resources),
		Store:          cfg.Store,
		ClientRegistry: cfg.Clients,
		Tokens:         ax.Tokens{AllowService: cfg.Allow, ResourceAuth: cfg.ResourceAuth},
		Extensions:     protocol.Extensions{DPoP: cloneOption(cfg.DPoP)},
	}
	if err := c.prepareClients(&h); err != nil {
		return nil, err
	}
	mux := new(endpoints.Router)
	metadata := c.mountOAuth(mux, h.Engine(), h)
	metadata["response_types_supported"] = []string{}
	mux.HandleFunc(ax.EndpointDiscovery, "GET "+endpoints.OAuthMetadata, func(w http.ResponseWriter, r *http.Request) {
		jsonout(w, metadata)
	})
	handler, err := mux.Handler(nil, layers...)
	if err != nil {
		return nil, err
	}
	return endpoints.Mount(handler, func(*http.Request) string { return c.Issuer }, c.serviceOnly), nil
}

func (c providerConfig) issueServiceToken(w http.ResponseWriter, r *http.Request, db protocol.Engine, h protocol.Host, v url.Values) {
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
	if !slices.Contains(entry.GrantTypes, ax.GrantTypeClientCredentials) || !v.Has("resource") && len(h.Resources) == 0 && !slices.Contains(entry.Audiences, c.Audience) {
		reject(400, "unauthorized_client")
		return
	}
	for k, vals := range v {
		if k == "resource" {
			continue
		}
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
	target, err := c.target(v, entry, "")
	if err != nil {
		reject(400, "invalid_target")
		return
	}
	if err := c.consumeProof(r, db, h); err != nil {
		rejectGrant(w, err, "invalid_dpop_proof")
		return
	}
	svc := ax.ServiceIdentity{ClientID: entry.ID, Audience: target, Scopes: scopes}
	if err := h.AllowMachine(r.Context(), svc); err != nil {
		rejectGrant(w, err, "access_denied")
		return
	}
	const ttl = 10 * time.Minute
	tok := random()
	issued, err := db.PublishService(r.Context(), protocol.ServiceIssue{ClientRevision: entry.Revision, AccessHash: digest(tok), Identity: svc, TTL: ttl})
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
