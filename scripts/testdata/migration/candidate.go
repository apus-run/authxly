package consumer

import (
	"context"

	ax "github.com/apus-run/authxly"
)

func directory(l ax.Ledger, h *ax.Dependencies) {
	h.ClientRegistry = l
}

func update(ctx context.Context, s ax.Store, write func(ax.Tx) error) error {
	return s.Update(ctx, write)
}
