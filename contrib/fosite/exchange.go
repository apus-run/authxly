package fosite

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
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

	ref, body, _, offlineSurvives, err := db.InspectAccessToken(r.Context(), digest(subTok))
	if err != nil {
		reject(503, "temporarily_unavailable")
		return
	}
	if body == nil {
		reject(400, "invalid_grant")
		return
	}
	var srcRec record
	if json.Unmarshal(body, &srcRec) != nil || srcRec.Version != 1 || srcRec.Issuer != c.Issuer || srcRec.Code.Subject == "" {
		reject(400, "invalid_grant")
		return
	}
	srcAccess := ax.Access{Subject: srcRec.Code.Subject, ClientID: srcRec.ClientID, Audience: srcRec.Audience, Scopes: srcRec.Code.Scopes}
	if err := h.BoundRefresh(r.Context(), ref, srcAccess, offlineSurvives); err != nil {
		if errors.Is(err, ax.ErrDenied) {
			reject(400, "invalid_grant")
			return
		}
		reject(503, "temporarily_unavailable")
		return
	}

	var actorSub, actorClient string
	if actorTok != "" {
		aRef, aBody, _, aOffline, err := db.InspectAccessToken(r.Context(), digest(actorTok))
		if err != nil {
			reject(503, "temporarily_unavailable")
			return
		}
		if aBody == nil {
			reject(400, "invalid_grant")
			return
		}
		var aRec record
		if json.Unmarshal(aBody, &aRec) == nil && aRec.Version == 1 && aRec.Issuer == c.Issuer && aRec.Code.Subject != "" {
			aAcc := ax.Access{Subject: aRec.Code.Subject, ClientID: aRec.ClientID, Audience: aRec.Audience, Scopes: aRec.Code.Scopes}
			if err := h.BoundRefresh(r.Context(), aRef, aAcc, aOffline); err != nil {
				if errors.Is(err, ax.ErrDenied) {
					reject(400, "invalid_grant")
					return
				}
				reject(503, "temporarily_unavailable")
				return
			}
			actorSub = aRec.Code.Subject
			actorClient = aRec.ClientID
		} else {
			reject(400, "invalid_grant")
			return
		}
	}

	targetAud := v.Get("audience")
	if targetAud == "" {
		targetAud = v.Get("resource")
	}
	if targetAud == "" {
		targetAud = c.Audience
	}
	var reqScopes []string
	if rawScope := v.Get("scope"); rawScope != "" {
		reqScopes = strings.Split(rawScope, " ")
	}
	dec, err := h.AuthorizeExchange(r.Context(), ax.TokenExchangeRequest{
		ClientID:           entry.ID,
		Subject:            srcRec.Code.Subject,
		SourceClientID:     srcRec.ClientID,
		SourceAudience:     srcRec.Audience,
		SourceScopes:       srcRec.Code.Scopes,
		TargetAudience:     targetAud,
		RequestedScopes:    reqScopes,
		ActorSubject:       actorSub,
		ActorClientID:      actorClient,
		RequestedTokenType: ax.TokenTypeAccessToken,
	})
	if err != nil {
		if errors.Is(err, ax.ErrDenied) {
			reject(400, "access_denied")
			return
		}
		reject(503, "temporarily_unavailable")
		return
	}
	exRec := record{
		Version:  1,
		Issuer:   c.Issuer,
		Audience: dec.Audience,
		ClientID: entry.ID,
		Code: snapshot{
			Subject: srcRec.Code.Subject,
			Scopes:  slices.Clone(dec.Scopes),
		},
		Open: slices.Contains(dec.Scopes, "openid"),
	}
	exBody, err := json.Marshal(exRec)
	if err != nil {
		reject(503, "temporarily_unavailable")
		return
	}
	newTok := random()
	issued, err := db.PublishExchange(r.Context(), digest(random()), digest(newTok), ref, entry.ID, srcRec.Code.Subject, dec.Audience, exBody, dec.TTL)
	if err != nil {
		if errors.Is(err, ax.ErrDenied) {
			reject(400, "invalid_grant")
			return
		}
		reject(503, "temporarily_unavailable")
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
