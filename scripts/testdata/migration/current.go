package consumer

import (
	"context"
	"encoding/json"
	"net/http"

	ax "github.com/apus-run/authxly"
)

func configure(l ax.Ledger, h *ax.Dependencies) {
	h.ClientRegistry = l
	h.UI = func(ui ax.Interactions) (string, http.Handler) {
		return "/approve", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, err := ax.Bind(r)
			if err != nil {
				w.WriteHeader(403)
				return
			}
			id := ax.InteractionID(r.Form.Get("id"))
			if r.Method == "GET" {
				p, err := ui.Get(r.Context(), id, b)
				if err != nil || p.Kind != ax.PromptConsent {
					w.WriteHeader(403)
					return
				}
				_ = json.NewEncoder(w).Encode(p)
				return
			}
			next, err := ui.Approve(r.Context(), id, b, ax.GrantDecision{Scopes: []string{"read"}})
			if err != nil {
				w.WriteHeader(403)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func update(ctx context.Context, s ax.Store, write func(ax.Tx) error) error {
	return s.Update(ctx, write)
}
