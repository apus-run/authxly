package ssohttp

import (
	"errors"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/check"
)

// Validate checks dependencies common to interactive providers before mounting routes.
func Validate(h ax.Dependencies) error {
	b := h.Browser
	if err := check.Host(h.Store, b.Login, b.Status, b.Policy); err != nil {
		return err
	}
	switch {
	case b.UI == nil:
		return errors.New("authxly: missing Browser.UI")
	case b.Logout != nil && b.EndSession == nil:
		return errors.New("authxly: Browser.Logout requires EndSession")
	case b.ConsentTTL < 0 || b.ConsentTTL > 0 && b.Consents == nil:
		return errors.New("authxly: nonnegative ConsentTTL requires Consents")
	case b.Consents != nil && check.Nil(b.Consents):
		return errors.New("authxly: nil Consents")
	case h.Claims != nil && check.Nil(h.Claims):
		return errors.New("authxly: nil Claims")
	case h.KeySet != nil && check.Nil(h.KeySet):
		return errors.New("authxly: nil KeySet")
	}
	return nil
}
