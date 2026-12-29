//go:build !standalone

package fosite_test

import (
	"context"
	"net/http"
	"net/url"

	n "github.com/apus-run/authnly/core"
	z "github.com/apus-run/authzly/core"
	gn "github.com/apus-run/gala/components/authn"
	gz "github.com/apus-run/gala/components/authz"
	"github.com/ory/fosite"
)

var (
	_ func(context.Context) (*n.AuthContext, bool)                        = n.AuthFromContext
	_ func(context.Context) (*gn.SessionClaims, bool)                     = gn.FromContext[*gn.SessionClaims]
	_ func(context.Context) (*n.AuthContext, bool)                        = gn.FromContext[*n.AuthContext]
	_ func(*gn.SessionAuth, context.Context, string) error                = (*gn.SessionAuth).Logout
	_ func(*n.Manager, context.Context, n.TokenValue) error               = (*n.Manager).Logout
	_ func(string, z.Subject, z.Resource, string) z.Request               = z.NewRequest
	_ z.Authorizer                                                        = (*z.Engine)(nil)
	_ func(*z.Engine, context.Context, []z.Request) ([]z.Decision, error) = (*z.Engine).BatchCheck
	_ func(*gz.Authorizer, [][]any) ([]bool, error)                       = (*gz.Authorizer).BatchEnforce
	_ func(*gz.Authorizer, ...any) (bool, error)                          = (*gz.Authorizer).Enforce
	_ fosite.ClientAuthenticationStrategy                                 = (func(context.Context, *http.Request, url.Values) (fosite.Client, error))(nil)
)
