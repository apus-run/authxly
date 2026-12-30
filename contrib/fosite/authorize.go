package fosite

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/ory/fosite/handler/openid"
)

func (c Config) registration(ctx context.Context, q url.Values, refresh *ax.RefreshConfig) (ax.Client, error) {
	client, found, err := c.resolveClient(ctx, q.Get("client_id"))
	if err != nil {
		return ax.Client{}, err
	}
	if !found {
		return ax.Client{}, ax.ErrDenied
	}
	return client, c.validateRegistration(client, q, refresh)
}

func (c Config) validateRegistration(client ax.Client, q url.Values, refresh *ax.RefreshConfig) error {
	if q.Get("response_type") != "code" {
		return ax.ErrDenied
	}
	for k, values := range q {
		switch k {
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
	if client.ID != q.Get("client_id") || !client.MatchesRedirect(q.Get("redirect_uri")) || q.Get("code_challenge_method") != "S256" {
		return ax.ErrDenied
	}
	scopes := strings.Split(q.Get("scope"), " ")
	if !client.Allows(ax.GrantTypeAuthorizationCode, c.Audience, scopes) {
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

func registrationError(w http.ResponseWriter, err error, denied int) {
	if !ax.IsDenied(err) {
		denied = http.StatusServiceUnavailable
	}
	w.WriteHeader(denied)
}

// Native public clients always require interactive consent. Both lookup and
// saving must refer to the same registration that was shown to the user.
func (c Config) rememberedConsent(ctx context.Context, db ax.Ledger, h Dependencies, subject string, client ax.Client) (ax.ConsentKey, ax.RememberedConsent, error) {
	if client.Public && slices.ContainsFunc(client.RedirectURIs, func(u string) bool { return !strings.HasPrefix(u, "https://") }) {
		return ax.ConsentKey{}, ax.RememberedConsent{}, nil
	}
	key, ok, err := db.ConsentKeyFor(ctx, subject, client.ID, c.Audience)
	if err != nil || !ok || key.ClientRevision != client.Revision {
		return ax.ConsentKey{}, ax.RememberedConsent{}, err
	}
	rc, found, err := h.Consents.Find(ctx, key)
	if !found {
		rc = ax.RememberedConsent{}
	}
	return key, rc, err
}

func (c Config) saveRememberedConsent(ctx context.Context, db ax.Ledger, h Dependencies, subject string, client ax.Client, approved []string) {
	key, prev, err := c.rememberedConsent(ctx, db, h, subject, client)
	if err != nil || key.ClientID == "" {
		return
	}
	now := time.Now()
	merged := slices.Clone(approved)
	if prev.ExpiresAt.IsZero() || now.Before(prev.ExpiresAt) {
		for _, sc := range prev.Scopes {
			if !slices.Contains(merged, sc) {
				merged = append(merged, sc)
			}
		}
	}
	_ = h.Consents.Save(ctx, key, ax.RememberedConsent{
		Scopes:    merged,
		ExpiresAt: now.Add(h.ConsentDuration()),
	})
}

func (c Config) authorize(db ax.Ledger, h Dependencies, w http.ResponseWriter, r *http.Request, client ax.Client, pending, loginID, browser string, remember bool, at time.Time, id ax.Identity) {
	ctx := r.Context()
	q := r.URL.Query()
	p, m := c.protocol(client, q.Get("redirect_uri"), c.priv)
	ar, err := p.NewAuthorizeRequest(ctx, r)
	if err != nil {
		http.Error(w, "request rejected", 400)
		return
	}
	access := ax.Access{ClientRevision: client.Revision, Subject: id.Subject, ClientID: ar.GetClient().GetID(), Audience: c.Audience, Scopes: slices.Clone(ar.GetRequestedScopes())}
	if err := h.Bound(ctx, id.SessionRef, access); err != nil {
		if pending == "" {
			c.redirectAccessError(w, r, q, err)
		} else {
			registrationError(w, err, 403)
		}
		return
	}
	// The approve endpoint binds a single consent to this server-side request.
	for _, s := range ar.GetRequestedScopes() {
		ar.GrantScope(s)
	}
	session := openid.NewDefaultSession()
	session.Subject = id.Subject
	session.Claims.Subject = id.Subject
	session.Claims.AuthTime = id.AuthTime
	session.Claims.RequestedAt = at
	if ar.GetGrantedScopes().Has("openid") {
		if sid := ax.SessionID(c.Issuer, ar.GetClient().GetID(), id.SessionRef); sid != "" {
			session.Claims.Add("sid", sid)
		}
	}
	resp, err := p.NewAuthorizeResponse(ctx, ar, session)
	if err != nil {
		w.WriteHeader(503)
		return
	}
	code := resp.GetCode()
	if len(m.AuthorizeCodes) != 1 || len(m.PKCES) != 1 {
		w.WriteHeader(500)
		return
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
		w.WriteHeader(500)
		return
	}
	b, err := json.Marshal(rec)
	if err != nil {
		w.WriteHeader(503)
		return
	}
	var ok bool
	var e error
	switch {
	case pending != "":
		ok, e = db.Approve(ctx, digest(code), id.SessionRef, b, pending)
	case loginID != "":
		ok, e = db.ApproveSilentFromLogin(ctx, loginID, browser, digest(code), id.SessionRef, b, access, q.Get("redirect_uri"))
	default:
		ok, e = db.ApproveSilent(ctx, digest(code), id.SessionRef, b, access, q.Get("redirect_uri"))
	}
	if e != nil {
		registrationError(w, e, 403)
		return
	}
	if !ok {
		w.WriteHeader(403)
		return
	}
	if pending != "" && remember && h.Consents != nil {
		c.saveRememberedConsent(ctx, db, h, id.Subject, client, access.Scopes)
	}
	h.NotifyGrantIssued(ctx, digest(code), access)
	resp.AddParameter("iss", c.Issuer)
	p.WriteAuthorizeResponse(ctx, w, ar, resp)
}
func browserProof(c Config, id ax.Identity, csrf, browserHash string) string {
	raw, _ := json.Marshal([]string{c.Issuer, c.Audience, id.Subject, id.SessionRef, csrf, browserHash})
	return digest(string(raw))
}
