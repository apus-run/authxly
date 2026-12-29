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

	ax "github.com/apus-run/authxly"
	"github.com/ory/fosite/handler/openid"
)

func (c Config) registered(ctx context.Context, q url.Values) bool {
	if q.Get("response_type") != "code" {
		return false
	}
	for k, values := range q {
		switch k {
		case "client_id", "redirect_uri", "scope", "state", "code_challenge", "code_challenge_method", "response_type", "nonce", "prompt", "max_age":
		default:
			return false
		}
		if len(values) != 1 {
			return false
		}
		for _, ch := range values[0] {
			if ch < 0x20 || ch == 0x7f {
				return false
			}
		}
	}
	for _, k := range []string{"client_id", "redirect_uri", "scope", "state", "code_challenge", "code_challenge_method", "response_type"} {
		if len(q[k]) != 1 || q.Get(k) == "" {
			return false
		}
	}
	client, found, err := c.resolveClient(ctx, q.Get("client_id"))
	if err != nil || !found || !c.matchClientRedirect(client, q.Get("redirect_uri")) || q.Get("code_challenge_method") != "S256" {
		return false
	}
	scopes := strings.Split(q.Get("scope"), " ")
	seen := map[string]bool{}
	for _, sc := range scopes {
		if seen[sc] || !slices.Contains(client.Scopes, sc) {
			return false
		}
		seen[sc] = true
	}
	if seen["openid"] {
		return q.Get("nonce") != ""
	}
	return !q.Has("nonce") && !seen["profile"] && !seen["email"]
}

// isNativePublicClient returns true for RFC 8252 native public clients (non-HTTPS
// loopback or private-use URI scheme). Per RFC 8252 §8.6, native public clients
// must never silently bypass interactive user consent.
func (c Config) isNativePublicClient(ctx context.Context, clientID string) bool {
	cl, ok, err := c.resolveClient(ctx, clientID)
	if err != nil || !ok || !cl.Public {
		return false
	}
	if len(cl.redirects) > 0 {
		for _, u := range cl.redirects {
			if !strings.HasPrefix(u, "https://") {
				return true
			}
		}
		return false
	}
	return !strings.HasPrefix(cl.Redirect, "https://")
}

func (c Config) hasRememberedConsent(ctx context.Context, db ax.Ledger, h Dependencies, subject, clientID string, scopes []string) (bool, error) {
	if h.Consents == nil || c.isNativePublicClient(ctx, clientID) {
		return false, nil
	}
	key, ok, err := db.ConsentKeyFor(ctx, subject, clientID, c.Audience)
	if err != nil || !ok {
		return false, err
	}
	rc, found, err := h.Consents.Find(ctx, key)
	if err != nil || !found {
		return false, err
	}
	now := time.Now()
	if db.Now != nil {
		now = db.Now()
	}
	return rc.Covers(scopes, now), nil
}

func (c Config) saveRememberedConsent(ctx context.Context, db ax.Ledger, h Dependencies, subject, clientID string, approved []string) {
	if h.Consents == nil || len(approved) == 0 || c.isNativePublicClient(ctx, clientID) {
		return
	}
	key, ok, err := db.ConsentKeyFor(ctx, subject, clientID, c.Audience)
	if err != nil || !ok {
		return
	}
	now := time.Now()
	if db.Now != nil {
		now = db.Now()
	}
	merged := slices.Clone(approved)
	if prev, found, err := h.Consents.Find(ctx, key); err == nil && found && (prev.ExpiresAt.IsZero() || now.Before(prev.ExpiresAt)) {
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

func (c Config) authorize(db ax.Ledger, h Dependencies, w http.ResponseWriter, r *http.Request, pending, loginID, browser string, remember bool, at time.Time, id ax.Identity) {
	ctx := r.Context()
	q := r.URL.Query()
	if !c.registered(ctx, q) {
		http.Error(w, "bad request", 400)
		return
	}
	p, m := c.protocol(ctx, q.Get("client_id"), q.Get("redirect_uri"))
	ar, err := p.NewAuthorizeRequest(ctx, r)
	if err != nil {
		http.Error(w, "request rejected", 400)
		return
	}
	access := ax.Access{Subject: id.Subject, ClientID: ar.GetClient().GetID(), Audience: c.Audience, Scopes: slices.Clone(ar.GetRequestedScopes())}
	if err := h.Bound(ctx, id.SessionRef, access); err != nil {
		if pending == "" {
			c.redirectAccessError(w, r, q, err)
		} else if errors.Is(err, ax.ErrDenied) {
			w.WriteHeader(403)
		} else {
			w.WriteHeader(503)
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
	rec := record{Version: 1, Issuer: c.Issuer, Audience: c.Audience, ClientID: ar.GetClient().GetID()}
	for _, a := range m.AuthorizeCodes {
		rec.Code = pack(a.Requester)
	}
	for _, a := range m.PKCES {
		rec.PKCE = pack(a)
	}
	if a := m.IDSessions[code]; a != nil {
		rec.Open = true
		rec.OIDC = pack(a)
	}
	if rec.Code.ID == "" || rec.PKCE.ID != rec.Code.ID || rec.Open != ar.GetGrantedScopes().Has("openid") || (rec.Open && rec.OIDC.ID != rec.Code.ID) {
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
		w.WriteHeader(503)
		return
	}
	if !ok {
		w.WriteHeader(403)
		return
	}
	if pending != "" && remember && h.Consents != nil {
		c.saveRememberedConsent(ctx, db, h, id.Subject, rec.ClientID, rec.Code.Scopes)
	}
	h.NotifyGrantIssued(ctx, digest(code), ax.Access{Subject: id.Subject, ClientID: rec.ClientID, Audience: c.Audience, Scopes: slices.Clone(rec.Code.Scopes)})
	resp.AddParameter("iss", c.Issuer)
	p.WriteAuthorizeResponse(ctx, w, ar, resp)
}
func proof(c Config, id ax.Identity, csrf string) string {
	raw, _ := json.Marshal([]string{c.Issuer, c.Audience, id.Subject, id.SessionRef, csrf})
	return digest(string(raw))
}

func browserProof(c Config, id ax.Identity, csrf, browserHash string) string {
	raw, _ := json.Marshal([]string{c.Issuer, c.Audience, id.Subject, id.SessionRef, csrf, browserHash})
	return digest(string(raw))
}
