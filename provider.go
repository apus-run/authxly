package authxly

import (
	"context"
	"net/http"
)

// Browser configures the HTTP-facing callbacks. Policy, session status and
// remembered consents always come from the bound Authority.
type Browser struct {
	Login       Current
	UI          UI
	EndSession  EndSession
	Logout      func(http.ResponseWriter, *http.Request, LogoutConfirmation)
	GrantIssued func(context.Context, GrantID, Access)
}

// ResourceAuth authenticates a resource server and returns its audience.
type ResourceAuth func(ctx context.Context, id, secret string) (string, error)

// Tokens enables service accounts, resource endpoints and refresh rotation.
type Tokens struct {
	AllowService AllowService
	// ResourceAuth enables introspection and revocation together.
	ResourceAuth ResourceAuth
	Refresh      *RefreshConfig
}

func Wrap(h http.Handler, outerToInner ...Middleware) http.Handler {
	for i := len(outerToInner) - 1; i >= 0; i-- {
		h = outerToInner[i](h)
	}
	return h
}
