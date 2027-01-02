package ssohttp

import (
	"fmt"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/check"
	"github.com/apus-run/authxly/internal/protocol"
)

// Validate checks dependencies common to interactive providers before mounting routes.
func Validate(h protocol.Host) error {
	b := h.Browser
	if err := check.Host(h.Store, b.Login, b.Status, b.Policy); err != nil {
		return fmt.Errorf("%v: %w", err, ax.ErrInvalid)
	}
	switch {
	case b.UI == nil:
		return fmt.Errorf("authxly: missing Browser.UI: %w", ax.ErrInvalid)
	case b.Logout != nil && b.EndSession == nil:
		return fmt.Errorf("authxly: Browser.Logout requires EndSession: %w", ax.ErrInvalid)

	}
	return nil
}
