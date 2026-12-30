package authxly

import (
	"context"
	"slices"
)

// ClaimsTarget identifies where custom claims will be emitted.
type ClaimsTarget string

const (
	ClaimsTargetIDToken  ClaimsTarget = "id_token"
	ClaimsTargetUserInfo ClaimsTarget = "userinfo"
)

// ClaimsRequest describes the authenticated authorization context for resolving
// custom claims.
type ClaimsRequest struct {
	Subject       string
	ClientID      string
	Audience      string
	GrantedScopes []string
	Target        ClaimsTarget
}

// ClaimsSource resolves optional custom claims for ID Tokens or UserInfo.
// Any protocol-reserved OIDC/OAuth2 claim returned by a ClaimsSource is stripped
// by the built-in 19-field guard and can never overwrite protocol claims.
type ClaimsSource interface {
	Claims(ctx context.Context, req ClaimsRequest) (map[string]any, error)
}

// ClaimsSourceFunc adapts a function into a ClaimsSource.
type ClaimsSourceFunc func(ctx context.Context, req ClaimsRequest) (map[string]any, error)

func (f ClaimsSourceFunc) Claims(ctx context.Context, req ClaimsRequest) (map[string]any, error) {
	if f == nil {
		return nil, nil
	}
	return f(ctx, req)
}

// reservedClaimSet defines the 19 OIDC/OAuth2 protocol-reserved claims that
// custom ClaimsSources are strictly prohibited from setting or overwriting.
var reservedClaimSet = map[string]struct{}{
	"iss":       {},
	"sub":       {},
	"aud":       {},
	"exp":       {},
	"iat":       {},
	"nbf":       {},
	"jti":       {},
	"auth_time": {},
	"nonce":     {},
	"acr":       {},
	"amr":       {},
	"azp":       {},
	"at_hash":   {},
	"c_hash":    {},
	"sid":       {},
	"client_id": {},
	"scope":     {},
	"act":       {},
	"events":    {},
}

var reservedClaimList = []string{
	"acr",
	"act",
	"amr",
	"at_hash",
	"aud",
	"auth_time",
	"azp",
	"c_hash",
	"client_id",
	"events",
	"exp",
	"iat",
	"iss",
	"jti",
	"nbf",
	"nonce",
	"scope",
	"sid",
	"sub",
}

// IsReservedClaim reports whether name is one of the 19 OIDC/OAuth2
// protocol-reserved claims protected from custom claim injection.
func IsReservedClaim(name string) bool {
	_, ok := reservedClaimSet[name]
	return ok
}

// ReservedClaims returns a sorted copy of all 19 protected protocol claim names.
func ReservedClaims() []string {
	return slices.Clone(reservedClaimList)
}

// SanitizeClaims returns a new map containing only non-empty, non-reserved
// custom claims from raw. Returns nil when no allowed claims remain.
func SanitizeClaims(raw map[string]any) map[string]any {
	if len(raw) == 0 {
		return nil
	}
	var out map[string]any
	for k, v := range raw {
		if k == "" || IsReservedClaim(k) {
			continue
		}
		if out == nil {
			out = make(map[string]any, len(raw))
		}
		out[k] = v
	}
	return out
}

// ChainClaims composes multiple ClaimsSources in order. Later non-reserved keys
// overwrite earlier keys, nil sources are ignored, reserved claims are stripped
// at every layer, and any error or context cancellation fails closed.
func ChainClaims(sources ...ClaimsSource) ClaimsSource {
	list := slices.Clone(sources)
	return ClaimsSourceFunc(func(ctx context.Context, req ClaimsRequest) (map[string]any, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var merged map[string]any
		for _, src := range list {
			if src == nil {
				continue
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			layerReq := req
			layerReq.GrantedScopes = slices.Clone(req.GrantedScopes)
			part, err := src.Claims(ctx, layerReq)
			if err != nil {
				return nil, err
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			for k, v := range part {
				if k == "" || IsReservedClaim(k) {
					continue
				}
				if merged == nil {
					merged = make(map[string]any, len(part))
				}
				merged[k] = v
			}
		}
		return merged, nil
	})
}

// ResolveClaims resolves optional custom claims via Dependencies.Claims
// with defensive scope copying and the 19-field protocol-reserved claim guard.
func (h Dependencies) ResolveClaims(ctx context.Context, req ClaimsRequest) (map[string]any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if h.Claims == nil {
		return nil, nil
	}
	granted := req.GrantedScopes
	req.GrantedScopes = slices.Clone(granted)
	raw, err := h.Claims.Claims(ctx, req)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out := SanitizeClaims(raw)
	if !slices.Contains(granted, "profile") {
		delete(out, "name")
	}
	if !slices.Contains(granted, "email") {
		delete(out, "email")
		delete(out, "email_verified")
	}
	return out, nil
}

// Claims adapts a profile lookup to a source for the UserInfo endpoint.
// Skip the lookup when the client cannot receive either profile or email.
func (read ReadProfile) Claims(ctx context.Context, r ClaimsRequest) (map[string]any, error) {
	if read == nil || r.Target != ClaimsTargetUserInfo || (!slices.Contains(r.GrantedScopes, "profile") && !slices.Contains(r.GrantedScopes, "email")) {
		return nil, nil
	}
	profile, err := read(ctx, r.Subject, r.ClientID, slices.Clone(r.GrantedScopes))
	if err != nil {
		return nil, err
	}
	out := make(map[string]any)
	if profile.Name != "" && slices.Contains(r.GrantedScopes, "profile") {
		out["name"] = profile.Name
	}
	if slices.Contains(r.GrantedScopes, "email") {
		if profile.Email != "" {
			out["email"] = profile.Email
		}
		if profile.EmailVerified != nil {
			out["email_verified"] = *profile.EmailVerified
		}
	}
	return out, nil
}
