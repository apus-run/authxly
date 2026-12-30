package fosite

import (
	"bytes"
	"encoding/json"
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
	if err := c.consumeProof(r, db, h); err != nil {
		rejectGrant(w, err, "invalid_dpop_proof")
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
	access := rec.access()
	if v.Has("scope") {
		access.Scopes = requestedScopes(v.Get("scope"), rec.Code.Scopes)
		if access.Scopes == nil {
			reject(400, "invalid_scope")
			return
		}
	}
	if err := h.BoundRefresh(r.Context(), rg.SessionRef, access, rg.Offline); err != nil {
		rejectGrant(w, err, "invalid_grant")
		return
	}
	var payload []byte
	if !slices.Equal(access.Scopes, rec.Code.Scopes) {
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
		"scope":         strings.Join(access.Scopes, " "),
		"refresh_token": newRefresh,
	})
}
