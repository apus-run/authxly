package fosite

import (
	"context"
	"encoding/json"
	"net/http"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/endpoints"
	"github.com/apus-run/authxly/internal/protocol"
	"github.com/apus-run/authxly/internal/tokenhttp"
)

func jsonout(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (c providerConfig) mountOAuth(mux *endpoints.Router, db protocol.Engine, h protocol.Host) map[string]any {
	grantTypes, token := c.tokenHandler(db, h)
	mux.HandleFunc(ax.EndpointToken, "POST "+tokenPath, token)
	methods := []string{"client_secret_basic"}
	static, known := h.ClientRegistry.(*ax.StaticClients)
	if !c.serviceOnly && (!known || static.HasPublicClients()) {
		methods = append(methods, "none")
	}
	metadata := map[string]any{
		"issuer":                                c.Issuer,
		"token_endpoint":                        c.Issuer + tokenPath,
		"grant_types_supported":                 grantTypes,
		"token_endpoint_auth_methods_supported": methods,
	}
	if h.Tokens.ResourceAuth != nil {
		metadata["introspection_endpoint"] = c.Issuer + "/introspect"
		metadata["revocation_endpoint"] = c.Issuer + "/revoke"
		metadata["introspection_endpoint_auth_methods_supported"] = []string{"client_secret_basic"}
		metadata["revocation_endpoint_auth_methods_supported"] = methods
		mux.HandleFunc(ax.EndpointIntrospect, "/introspect", c.resourceHandler(h, false))
		mux.HandleFunc(ax.EndpointRevoke, "/revoke", c.resourceHandler(h, true))
	}
	return metadata
}

// Client authentication runs before the ledger opens its write transaction.
func (c providerConfig) resourceHandler(h protocol.Host, revoke bool) http.HandlerFunc {
	svc := tokenhttp.Service{
		Host:   h,
		Issuer: func(*http.Request) string { return c.Issuer },
		Client: func(ctx context.Context, id, secret string) error {
			v, ok, err := c.resolveClient(ctx, id)
			if err != nil {
				return err
			}
			if !ok {
				return ax.ErrDenied
			}
			return c.verifyClientSecret(ctx, v, secret)
		},
		PublicClient: func(ctx context.Context, id string) error {
			v, ok, err := c.resolveClient(ctx, id)
			if err != nil {
				return err
			}
			if !ok || !v.Public {
				return ax.ErrDenied
			}
			return nil
		},
		Resolve:     func(raw string) (string, string) { return digest(raw), "" },
		ServiceOnly: c.serviceOnly,
	}
	if c.serviceOnly {
		svc.PublicClient = nil
	}
	return svc.Handler(revoke)
}
