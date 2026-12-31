package consumer

import (
	"context"
	"encoding/json"
	"net/http"

	ax "github.com/apus-run/authxly"
)

const approvedScope = "read"

func configure(h *ax.Dependencies) {
	// Use the default local client directory.
	h.Browser.UI = ax.FormUI("/approve", func(w http.ResponseWriter, _ *http.Request, p ax.FormPrompt) {
		_ = json.NewEncoder(w).Encode(p)
	})
}

func update(ctx context.Context, s ax.Store, write func(ax.Tx) error) error {
	return s.Update(ctx, write)
}
