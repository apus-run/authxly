package fosite

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	ax "github.com/apus-run/authxly"
)

func (c Config) exchangeToken(w http.ResponseWriter, r *http.Request, db ax.Ledger, h Dependencies, v url.Values) {
	reject := oauthErrorWriter(w)
	if v.Has("client_secret") || v.Has("client_id") {
		reject(401, "invalid_client")
		return
	}
	entry, status, code := c.basicClient(r)
	if status != 0 {
		reject(status, code)
		return
	}
	for k, vals := range v {
		if len(vals) != 1 {
			reject(400, "invalid_request")
			return
		}
		switch k {
		case "grant_type", "subject_token", "subject_token_type", "audience", "resource", "scope", "requested_token_type", "actor_token", "actor_token_type":
		default:
			reject(400, "invalid_request")
			return
		}
	}
	subTok := v.Get("subject_token")
	if subTok == "" || v.Get("subject_token_type") != ax.TokenTypeAccessToken {
		reject(400, "invalid_request")
		return
	}
	reqType := v.Get("requested_token_type")
	if reqType != "" && reqType != ax.TokenTypeAccessToken {
		reject(400, "invalid_request")
		return
	}
	actorTok := v.Get("actor_token")
	actorType := v.Get("actor_token_type")
	if (actorTok != "") != (actorType != "") {
		reject(400, "invalid_request")
		return
	}
	if actorTok != "" && (!h.Exchange.AllowDelegation || actorType != ax.TokenTypeAccessToken) {
		reject(400, "invalid_request")
		return
	}

	targetAud := c.Audience
	if v.Has("audience") {
		targetAud = v.Get("audience")
	}
	if v.Has("resource") {
		if v.Has("audience") && v.Get("resource") != targetAud {
			reject(400, "invalid_request")
			return
		}
		targetAud = v.Get("resource")
	}
	if strings.TrimSpace(targetAud) == "" {
		reject(400, "invalid_request")
		return
	}
	var reqScopes []string
	if v.Has("scope") {
		reqScopes = requestedScopes(v.Get("scope"), entry.Scopes)
		if reqScopes == nil {
			reject(400, "invalid_scope")
			return
		}
	}
	if err := c.consumeProof(r, db, h); err != nil {
		rejectGrant(w, err, "invalid_dpop_proof")
		return
	}
	ref, source, err := c.checkBinding(r.Context(), db, h, digest(subTok), false)
	var actor ax.Access
	if err == nil && actorTok != "" {
		_, actor, err = c.checkBinding(r.Context(), db, h, digest(actorTok), false)
	}
	if err != nil {
		rejectGrant(w, err, "invalid_grant")
		return
	}

	dec, err := h.AuthorizeExchange(r.Context(), ax.TokenExchangeRequest{
		ClientID:           entry.ID,
		Subject:            source.Subject,
		SourceClientID:     source.ClientID,
		SourceAudience:     source.Audience,
		SourceScopes:       source.Scopes,
		TargetAudience:     targetAud,
		RequestedScopes:    reqScopes,
		ActorSubject:       actor.Subject,
		ActorClientID:      actor.ClientID,
		RequestedTokenType: ax.TokenTypeAccessToken,
	})
	if err != nil {
		rejectGrant(w, err, "access_denied")
		return
	}
	if !entry.allowsScopes(dec.Scopes) || !entry.allowsExchange(dec.Audience) {
		reject(400, "access_denied")
		return
	}
	exBody, err := c.marshalAccess(ax.GrantTypeTokenExchange, ax.Access{
		Subject: source.Subject, ClientID: entry.ID, Audience: dec.Audience, Scopes: dec.Scopes,
	}, "")
	if err != nil {
		reject(503, "temporarily_unavailable")
		return
	}
	newTok := random()
	issued, err := db.PublishExchange(r.Context(), digest(random()), digest(newTok), ref, entry.ID, source.Subject, dec.Audience, exBody, dec.TTL)
	if err != nil {
		rejectGrant(w, err, "invalid_grant")
		return
	}
	if !issued {
		reject(400, "invalid_grant")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token":      newTok,
		"issued_token_type": ax.TokenTypeAccessToken,
		"token_type":        "Bearer",
		"expires_in":        int64(dec.TTL / time.Second),
		"scope":             strings.Join(dec.Scopes, " "),
	})
}
