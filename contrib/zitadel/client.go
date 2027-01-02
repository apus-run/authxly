package zitadel

import (
	"context"
	"slices"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	ax "github.com/apus-run/authxly"
)

// Only the native code flow with Basic authentication and opaque tokens
// is implemented by this adapter. Native storage supplies keys, not clients.
type codeClient struct {
	registration ax.Client
	browser      *browserState
}

func (s *Storage) GetClientByClientID(ctx context.Context, id string) (op.Client, error) {
	v, ok, err := s.deps.ResolveClient(ctx, id)
	if err != nil {
		return nil, dependencyError(ctx, err)
	}
	if !ok || v.Public || !v.Allows(ax.GrantTypeAuthorizationCode, s.audience, []string{"openid"}) {
		return nil, ax.ErrDenied
	}
	bs, _ := ctx.Value(browserKey{}).(*browserState)
	return codeClient{v, bs}, nil
}
func (c codeClient) GetID() string          { return string(c.registration.ID) }
func (c codeClient) RedirectURIs() []string { return slices.Clone(c.registration.RedirectURIs) }
func (c codeClient) PostLogoutRedirectURIs() []string {
	return slices.Clone(c.registration.LogoutRedirectURIs)
}
func (codeClient) ApplicationType() op.ApplicationType { return op.ApplicationTypeWeb }
func (codeClient) AuthMethod() oidc.AuthMethod         { return oidc.AuthMethodBasic }
func (codeClient) ResponseTypes() []oidc.ResponseType {
	return []oidc.ResponseType{oidc.ResponseTypeCode}
}
func (codeClient) GrantTypes() []oidc.GrantType { return []oidc.GrantType{oidc.GrantTypeCode} }
func (c codeClient) LoginURL(string) string {
	if c.browser == nil {
		return ""
	}
	return c.browser.dest
}
func (codeClient) AccessTokenType() op.AccessTokenType { return op.AccessTokenTypeBearer }
func (codeClient) IDTokenLifetime() time.Duration      { return time.Hour }
func (codeClient) DevMode() bool                       { return false }
func (codeClient) RestrictAdditionalIdTokenScopes() func([]string) []string {
	return slices.Clone[[]string]
}
func (codeClient) RestrictAdditionalAccessTokenScopes() func([]string) []string {
	return slices.Clone[[]string]
}
func (c codeClient) IsScopeAllowed(scope string) bool {
	return slices.Contains(c.registration.Scopes, scope)
}
func (codeClient) IDTokenUserinfoClaimsAssertion() bool { return false }
func (codeClient) ClockSkew() time.Duration             { return 0 }
