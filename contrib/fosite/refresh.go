package fosite

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	ax "github.com/apus-run/authxly"
)

func (c Config) rotateRefresh(w http.ResponseWriter, r *http.Request, db ax.Ledger, h Dependencies, v url.Values) {
	reject := oauthErrorWriter(w)
	entry, status, code := c.formClient(r, v)
	if status != 0 {
		reject(status, code)
		return
	}
	for k, vals := range v {
		if len(vals) != 1 || (k != "grant_type" && k != "refresh_token" && k != "scope" && (!entry.Public || k != "client_id")) {
			reject(400, "invalid_request")
			return
		}
	}
	rawRefresh := v.Get("refresh_token")
	if rawRefresh == "" {
		reject(400, "invalid_request")
		return
	}
	oldHash := digest(rawRefresh)
	rg, reused, foundToken, err := db.PeekRefresh(r.Context(), oldHash)
	if err != nil {
		reject(503, "temporarily_unavailable")
		return
	}
	if !foundToken {
		reject(400, "invalid_grant")
		return
	}
	var rec record
	if json.Unmarshal(rg.Payload, &rec) != nil {
		reject(400, "invalid_grant")
		return
	}
	accepted, acceptErr := c.acceptsCtx(r.Context(), rec)
	if acceptErr != nil {
		reject(503, "temporarily_unavailable")
		return
	}
	if !accepted || rec.GrantType != "" || rec.ClientID != entry.ID {
		reject(400, "invalid_grant")
		return
	}
	if !c.consumeProof(w, r, db, h) {
		return
	}
	owns := func(b []byte) bool { return bytes.Equal(b, rg.Payload) }
	if reused {
		_, _, err := db.RotateRefresh(r.Context(), oldHash, random(), random(), h.Refresh.TTL(rg.Offline), owns)
		if err != nil {
			reject(503, "temporarily_unavailable")
			return
		}
		reject(400, "invalid_grant")
		return
	}
	scopes := rec.Code.Scopes
	if rawScope := v.Get("scope"); v.Has("scope") {
		reqScopes := strings.Split(rawScope, " ")
		seen := make(map[string]bool, len(reqScopes))
		for _, sc := range reqScopes {
			if sc == "" || seen[sc] || !slices.Contains(rec.Code.Scopes, sc) {
				reject(400, "invalid_scope")
				return
			}
			seen[sc] = true
		}
		scopes = reqScopes
	}
	access := ax.Access{Subject: rec.Code.Subject, ClientID: rec.ClientID, Audience: c.Audience, Scopes: scopes}
	if err := h.BoundRefresh(r.Context(), rg.SessionRef, access, rg.Offline); err != nil {
		if errors.Is(err, ax.ErrDenied) {
			reject(400, "invalid_grant")
			return
		}
		reject(503, "temporarily_unavailable")
		return
	}
	var payload []byte
	if !slices.Equal(scopes, rec.Code.Scopes) {
		payload, err = c.marshalAccess(rec.GrantType, access, rec.Code.Form.Get("redirect_uri"))
		if err != nil {
			reject(503, "temporarily_unavailable")
			return
		}
	}
	newRefresh := random()
	newAccess := random()
	_, rotated, err := db.RotateRefreshWithPayload(r.Context(), oldHash, digest(newRefresh), digest(newAccess), h.Refresh.TTL(rg.Offline), owns, payload)
	if err != nil {
		reject(503, "temporarily_unavailable")
		return
	}
	if !rotated {
		reject(400, "invalid_grant")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token":  newAccess,
		"token_type":    "Bearer",
		"expires_in":    599,
		"scope":         strings.Join(scopes, " "),
		"refresh_token": newRefresh,
	})
}
