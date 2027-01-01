package fosite

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/ory/fosite/handler/openid"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ssohttp"
)

func (c providerConfig) validateRegistration(client ax.Client, q url.Values, refresh *ax.RefreshConfig) error {
	if q.Get("response_type") != "code" {
		return ax.ErrDenied
	}
	for k, values := range q {
		switch k {
		case "resource":
			continue
		case "client_id", "redirect_uri", "scope", "state", "code_challenge", "code_challenge_method", "response_type", "nonce", "prompt", "max_age":
		default:
			return ax.ErrDenied
		}
		if len(values) != 1 {
			return ax.ErrDenied
		}
		for _, ch := range values[0] {
			if ch < 0x20 || ch == 0x7f {
				return ax.ErrDenied
			}
		}
	}
	for _, k := range []string{"client_id", "redirect_uri", "scope", "state", "code_challenge", "code_challenge_method", "response_type"} {
		if len(q[k]) != 1 || q.Get(k) == "" {
			return ax.ErrDenied
		}
	}
	if string(client.ID) != q.Get("client_id") || !client.MatchesRedirect(q.Get("redirect_uri")) || q.Get("code_challenge_method") != "S256" {
		return ax.ErrDenied
	}
	scopes := strings.Split(q.Get("scope"), " ")
	target, err := c.target(q, client, "")
	if err != nil {
		return err
	}
	if !client.Allows(ax.GrantTypeAuthorizationCode, target, scopes) {
		return ax.ErrDenied
	}
	if slices.Contains(scopes, "offline_access") && (refresh == nil || !slices.Contains(client.GrantTypes, ax.GrantTypeRefreshToken)) {
		return ax.ErrDenied
	}
	if slices.Contains(scopes, "openid") {
		if q.Get("nonce") == "" {
			return ax.ErrDenied
		}
	} else if q.Has("nonce") || slices.Contains(scopes, "profile") || slices.Contains(scopes, "email") {
		return ax.ErrDenied
	}
	return nil
}

func (c providerConfig) authorize(ctx context.Context, flow *ssohttp.Flow, approval ssohttp.Approval) (string, error) {
	db := flow.Engine(ctx)
	q, id, access := approval.Query, approval.Identity, approval.Access
	r, err := http.NewRequestWithContext(ctx, "GET", c.Issuer+authorizePath+"?"+q.Encode(), nil)
	if err != nil {
		return "", err
	}
	p, m := c.protocol(approval.Client, q.Get("redirect_uri"), nil)
	ar, err := p.NewAuthorizeRequest(ctx, r)
	if err != nil {
		return "", ax.ErrDenied
	}
	for _, scope := range access.Scopes {
		ar.GrantScope(scope)
	}
	session := openid.NewDefaultSession()
	session.Subject = string(id.Subject)
	session.Claims.Subject = string(id.Subject)
	session.Claims.AuthTime = id.AuthTime
	session.Claims.RequestedAt = requestedAt(q.Get("prompt"), approval.At, id.AuthTime)
	session.Claims.AuthenticationContextClassReference = id.ACR
	session.Claims.AuthenticationMethodsReferences = slices.Clone(id.AMR)
	if ar.GetGrantedScopes().Has("openid") {
		if sid := ax.SessionID(c.Issuer, ar.GetClient().GetID(), string(id.SessionRef)); sid != "" {
			session.Claims.Add("sid", sid)
		}
	}
	resp, err := p.NewAuthorizeResponse(ctx, ar, session)
	if err != nil {
		return "", err
	}
	code := resp.GetCode()
	if len(m.AuthorizeCodes) != 1 || len(m.PKCES) != 1 {
		return "", errors.New("fosite: incomplete authorization response")
	}
	var rec record
	for _, a := range m.AuthorizeCodes {
		rec.Code = pack(a.Requester)
	}
	for _, a := range m.PKCES {
		rec.PKCE = pack(a)
	}
	if a := m.IDSessions[code]; a != nil {
		rec.OIDC = pack(a)
	}
	if rec.Code.ID == "" || rec.PKCE.ID != rec.Code.ID || ar.GetGrantedScopes().Has("openid") && rec.OIDC.ID != rec.Code.ID {
		return "", errors.New("fosite: incomplete authorization response")
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return "", err
	}
	var ok bool
	switch {
	case approval.ID != "":
		ok, err = db.ApproveScopes(ctx, digest(code), string(id.SessionRef), b, digest(approval.ID), access.Scopes)
	case approval.LoginID != "":
		ok, err = db.ApproveSilentFromLogin(ctx, approval.LoginID, approval.Browser, digest(code), string(id.SessionRef), b, access, q.Get("redirect_uri"))
	default:
		ok, err = db.ApproveSilent(ctx, digest(code), string(id.SessionRef), b, access, q.Get("redirect_uri"))
	}
	if err != nil {
		return "", err
	}
	if !ok {
		return "", ax.ErrDenied
	}
	flow.Issued(ctx, digest(code), approval)
	resp.AddParameter("iss", c.Issuer)
	dest := ar.GetRedirectURI()
	params := dest.Query()
	for key, values := range resp.GetParameters() {
		params[key] = values
	}
	dest.RawQuery = params.Encode()
	return dest.String(), nil
}

// Upstream auth_time may have only second precision. Match the core's
// prompt=login check without changing prompt=none's ordering requirement.
func requestedAt(prompt string, requested, authenticated time.Time) time.Time {
	if slices.Contains(strings.Fields(prompt), "login") && authenticated.Before(requested) && authenticated.Unix() == requested.Unix() {
		return requested.Truncate(time.Second)
	}
	return requested
}
