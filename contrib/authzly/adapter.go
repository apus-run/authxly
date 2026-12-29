// Package authzly adapts Authzly's policy engine to authxly.Policy.
package authzly

import (
	"context"
	"errors"
	"slices"

	ax "github.com/apus-run/authxly"
	z "github.com/apus-run/authzly/core"
)

const (
	DefaultSubjectKind  = "user"
	DefaultResourceKind = "scope"
	DefaultAction       = "delegate"
)

// Policy evaluates each requested OAuth2/OIDC scope against an Authzly Engine via BatchCheck.
// Explicit policy denials return (false, nil); engine or configuration faults return (false, err).
type Policy struct {
	Engine *z.Engine
	// Tenant is the fixed Authzly tenant ID used when TenantFunc is nil.
	Tenant string
	// TenantFunc optionally resolves the tenant ID per request.
	TenantFunc func(context.Context, ax.Access) (string, error)
	// AllowedAudiences optionally restricts which audiences this policy accepts.
	AllowedAudiences []string
	SubjectKind      string
	ResourceKind     string
	Action           string
	// ResourceID maps (clientID, scope) to an Authzly resource ID.
	// Defaults to clientID + "-" + scope.
	ResourceID func(clientID, scope string) string
}

var _ ax.Policy = (*Policy)(nil)

func (p *Policy) Allow(ctx context.Context, a ax.Access) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if p == nil || p.Engine == nil {
		return false, errors.New("authzly policy: engine unavailable")
	}
	if a.Subject == "" || a.ClientID == "" || a.Audience == "" || len(a.Scopes) == 0 {
		return false, nil
	}
	if len(p.AllowedAudiences) > 0 && !slices.Contains(p.AllowedAudiences, a.Audience) {
		return false, nil
	}

	tenant := p.Tenant
	if p.TenantFunc != nil {
		var err error
		tenant, err = p.TenantFunc(ctx, a)
		if err != nil {
			return false, err
		}
	}
	if tenant == "" {
		return false, errors.New("authzly policy: missing tenant")
	}

	subKind := p.SubjectKind
	if subKind == "" {
		subKind = DefaultSubjectKind
	}
	resKind := p.ResourceKind
	if resKind == "" {
		resKind = DefaultResourceKind
	}
	action := p.Action
	if action == "" {
		action = DefaultAction
	}

	reqs := make([]z.Request, 0, len(a.Scopes))
	for _, sc := range a.Scopes {
		if sc == "" {
			return false, nil
		}
		resID := a.ClientID + "-" + sc
		if p.ResourceID != nil {
			resID = p.ResourceID(a.ClientID, sc)
		}
		reqs = append(reqs, z.NewRequest(
			tenant,
			z.Subject{Kind: subKind, ID: a.Subject},
			z.Resource{Kind: resKind, ID: resID},
			action,
		))
	}

	decisions, err := p.Engine.BatchCheck(ctx, reqs)
	if err != nil {
		return false, err
	}
	if len(decisions) != len(reqs) {
		return false, errors.New("authzly policy: decision count mismatch")
	}
	for _, d := range decisions {
		if !d.Allowed {
			return false, nil
		}
	}
	return true, nil
}
