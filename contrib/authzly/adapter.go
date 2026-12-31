// Package authzly adapts Authzly's policy engine to authxly.Policy.
package authzly

import (
	"context"
	"errors"
	"slices"

	z "github.com/apus-run/authzly/core"

	ax "github.com/apus-run/authxly"
)

const (
	DefaultSubjectKind  = "user"
	DefaultResourceKind = "scope"
	DefaultAction       = "delegate"
)

// Policy evaluates each requested OAuth2/OIDC scope against an Authzly Engine via BatchCheck.
// Only allowed scopes are offered. Configuration and engine failures propagate.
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

func (p *Policy) Decide(ctx context.Context, a ax.Access) (ax.Decision, error) {
	if err := ctx.Err(); err != nil {
		return ax.Decision{}, err
	}
	if p == nil || p.Engine == nil {
		return ax.Decision{}, errors.New("authzly policy: engine unavailable")
	}
	if a.Subject == "" || a.ClientID == "" || a.Audience == "" || len(a.Scopes) == 0 {
		return ax.Decision{}, nil
	}
	if len(p.AllowedAudiences) > 0 && !slices.Contains(p.AllowedAudiences, a.Audience) {
		return ax.Decision{}, nil
	}

	tenant := p.Tenant
	if p.TenantFunc != nil {
		var err error
		tenant, err = p.TenantFunc(ctx, a)
		if err != nil {
			return ax.Decision{}, err
		}
	}
	if tenant == "" {
		return ax.Decision{}, errors.New("authzly policy: missing tenant")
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
			return ax.Decision{}, nil
		}
		resID := string(a.ClientID) + "-" + sc
		if p.ResourceID != nil {
			resID = p.ResourceID(string(a.ClientID), sc)
		}
		reqs = append(reqs, z.NewRequest(
			tenant,
			z.Subject{Kind: subKind, ID: string(a.Subject)},
			z.Resource{Kind: resKind, ID: resID},
			action,
		))
	}

	decisions, err := p.Engine.BatchCheck(ctx, reqs)
	if err != nil {
		return ax.Decision{}, err
	}
	if len(decisions) != len(reqs) {
		return ax.Decision{}, errors.New("authzly policy: decision count mismatch")
	}
	var out ax.Decision
	for i, d := range decisions {
		if d.Allowed {
			out.Scopes = append(out.Scopes, a.Scopes[i])
		}
	}
	return out, nil
}
