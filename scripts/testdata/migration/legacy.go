package consumer

import (
	"context"

	ax "github.com/apus-run/authxly"
)

func directory(l ax.Ledger, h *ax.Dependencies) {
	h.LookupClient = l.LookupClient
	h.AuthenticateClient = l.VerifyClientSecret
}

func update(ctx context.Context, s ax.Store, write func(ax.Tx) error) error {
	return ax.Update(ctx, s, write)
}
