package model

import (
	"context"
	"slices"

	"github.com/apus-run/authxly/internal/check"
)

func ValidScope(scope string) bool {
	if scope == "" {
		return false
	}
	for _, r := range scope {
		if r < 0x21 || r > 0x7e || r == 0x22 || r == 0x5c {
			return false
		}
	}
	return true
}

// Check requires every scope, including at redemption and token use.
func Check(ctx context.Context, p Policy, a Access) error {
	d, err := Decide(ctx, p, a)
	if err != nil {
		return err
	}
	if len(d.Scopes) != len(a.Scopes) {
		return &Denial{Reason: ReasonScopeDenied}
	}
	return nil
}

// Decide validates the requested scopes and accepts only a nonempty subset.
func Decide(ctx context.Context, p Policy, a Access) (Decision, error) {
	if err := ctx.Err(); err != nil {
		return Decision{}, err
	}
	if check.Nil(p) || a.Subject == "" || a.ClientID == "" || a.Audience == "" || !ScopeSubset(a.Scopes, a.Scopes) {
		return Decision{}, ErrDenied
	}
	requested := a.Scopes
	a.Scopes = slices.Clone(requested)
	d, err := p.Decide(ctx, a)
	if err != nil {
		return Decision{}, err
	}
	if err := ctx.Err(); err != nil {
		return Decision{}, err
	}
	if !ScopeSubset(d.Scopes, requested) {
		return Decision{Reason: d.Reason}, &Denial{Reason: ReasonScopeDenied}
	}
	d.Scopes = slices.Clone(d.Scopes)
	return d, nil
}

// WithSession checks the active session before evaluating the policy.
func WithSession(next Policy, status SessionStatus, ref SessionRef) Policy {
	return DecisionFunc(func(ctx context.Context, a Access) (Decision, error) {
		if check.Nil(next) || check.Nil(status) || ref == "" || a.Subject == "" {
			return Decision{}, ErrDenied
		}
		if err := ctx.Err(); err != nil {
			return Decision{}, err
		}
		ok, err := status.Active(ctx, ref, a.Subject)
		if err != nil {
			return Decision{}, err
		}
		if !ok {
			return Decision{}, &Denial{Reason: ReasonSessionInactive}
		}
		if err := ctx.Err(); err != nil {
			return Decision{}, err
		}
		return next.Decide(ctx, a)
	})
}

// AllOf intersects decisions about the same original request.
func AllOf(policies ...Policy) Policy {
	ps := slices.Clone(policies)
	return DecisionFunc(func(ctx context.Context, a Access) (Decision, error) {
		if len(ps) == 0 {
			return Decision{}, ErrDenied
		}
		scopes := slices.Clone(a.Scopes)
		for _, p := range ps {
			d, err := Decide(ctx, p, a)
			if err != nil {
				return d, err
			}
			scopes = slices.DeleteFunc(scopes, func(s string) bool { return !slices.Contains(d.Scopes, s) })
			if len(scopes) == 0 {
				return Decision{Reason: d.Reason}, &Denial{Reason: ReasonScopeDenied}
			}
		}
		return Decision{Scopes: scopes}, nil
	})
}
