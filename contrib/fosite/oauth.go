package fosite

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/tokenhttp"
)

func jsonout(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (c Config) mountOAuth(mux *http.ServeMux, db ax.Ledger, h Dependencies) map[string]any {
	grantTypes, token := c.tokenHandler(db, h)
	mux.HandleFunc("POST "+tokenPath, token)
	methods := []string{"client_secret_basic"}
	if slices.ContainsFunc(c.Clients, func(v Client) bool { return v.Public }) {
		methods = append(methods, "none")
	}
	metadata := map[string]any{
		"issuer":                                c.Issuer,
		"token_endpoint":                        c.Issuer + tokenPath,
		"grant_types_supported":                 grantTypes,
		"token_endpoint_auth_methods_supported": methods,
	}
	if h.ResourceAuth != nil {
		metadata["introspection_endpoint"] = c.Issuer + "/introspect"
		metadata["revocation_endpoint"] = c.Issuer + "/revoke"
		metadata["introspection_endpoint_auth_methods_supported"] = []string{"client_secret_basic"}
		metadata["revocation_endpoint_auth_methods_supported"] = methods
		mux.HandleFunc("/introspect", c.resourceHandler(h, false))
		mux.HandleFunc("/revoke", c.resourceHandler(h, true))
	}
	return metadata
}

// Introspection checks the current registration in the request context.
// Revocation authenticates the caller first. Its ownership callbacks run
// inside a write transaction and must only decode the stored record.
func (c Config) resourceHandler(h Dependencies, revoke bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		svc := tokenhttp.Service{Host: h, Issuer: func(*http.Request) string { return c.Issuer },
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
			Resolve: func(raw string) (string, string) { return digest(raw), "" },
			Decode: func(data []byte) (ax.Access, error) {
				if c.serviceOnly {
					return ax.Access{}, ax.ErrDenied
				}
				var rec record
				if err := json.Unmarshal(data, &rec); err != nil {
					return ax.Access{}, err
				}
				if rec.Version != 1 || rec.Issuer != c.Issuer || rec.Audience != c.Audience || rec.ClientID == "" || rec.Code.Subject == "" {
					return ax.Access{}, ax.ErrDenied
				}
				if !revoke {
					ok, err := c.acceptsCtx(r.Context(), rec)
					if err != nil {
						return ax.Access{}, err
					}
					if !ok {
						return ax.Access{}, ax.ErrDenied
					}
				}
				return ax.Access{Subject: rec.Code.Subject, ClientID: rec.ClientID, Audience: c.Audience, Scopes: rec.Code.Scopes}, nil
			},
			DecodeService: func(data []byte) (ax.ServiceIdentity, error) {
				var rec serviceRecord
				if err := json.Unmarshal(data, &rec); err != nil {
					return ax.ServiceIdentity{}, err
				}
				if rec.Version != 1 || rec.Issuer != c.Issuer || rec.Audience != c.Audience || rec.ClientID == "" || len(rec.Scopes) == 0 {
					return ax.ServiceIdentity{}, ax.ErrDenied
				}
				if !revoke {
					cl, ok, err := c.resolveClient(r.Context(), rec.ClientID)
					if err != nil {
						return ax.ServiceIdentity{}, err
					}
					if !ok || cl.Public {
						return ax.ServiceIdentity{}, ax.ErrDenied
					}
					for _, sc := range rec.Scopes {
						if !slices.Contains(cl.Scopes, sc) {
							return ax.ServiceIdentity{}, ax.ErrDenied
						}
					}
				}
				return ax.ServiceIdentity{ClientID: rec.ClientID, Audience: rec.Audience, Scopes: rec.Scopes}, nil
			}}
		if c.serviceOnly {
			svc.PublicClient = nil
		}
		svc.Handler(revoke)(w, r)
	}
}
