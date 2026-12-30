package consumer

import (
	"context"
	"encoding/json"
	"net/http"

	ax "github.com/apus-run/authxly"
)

func configure(l ax.Ledger, h *ax.Dependencies) {
	h.LookupClient = l.LookupClient
	h.AuthenticateClient = l.VerifyClientSecret
	h.Consent = func(w http.ResponseWriter, _ *http.Request, c ax.Consent) { _ = json.NewEncoder(w).Encode(c) }
}

func update(ctx context.Context, s ax.Store, write func(ax.Tx) error) error {
	return ax.Update(ctx, s, write)
}
