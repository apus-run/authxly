package fosite

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/protocol"
)

func (c providerConfig) rotateRefresh(w http.ResponseWriter, r *http.Request, db protocol.Engine, h protocol.Host, v url.Values) {
	reject := oauthErrorWriter(w)
	entry, status, code := c.formClient(r, v)
	if status != 0 {
		reject(status, code)
		return
	}
	if !slices.Contains(entry.GrantTypes, ax.GrantTypeRefreshToken) {
		reject(400, "unauthorized_client")
		return
	}
	for k, vals := range v {
		if k == "resource" {
			continue
		}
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
	if !rg.MatchesClient(entry) {
		reject(400, "invalid_grant")
		return
	}
	if err := c.consumeProof(r, db, h); err != nil {
		rejectGrant(w, err, "invalid_dpop_proof")
		return
	}
	newRefresh, newAccess := random(), random()
	rotation := protocol.Rotation{
		ClientID:        rg.ClientID,
		RefreshHash:     oldHash,
		NextRefreshHash: digest(newRefresh),
		AccessHash:      digest(newAccess),
		TTL:             h.Tokens.Refresh.TTL(rg.Offline),
	}
	if reused {
		_, _, err := db.RotateRefresh(r.Context(), rotation)
		if err != nil {
			reject(503, "temporarily_unavailable")
			return
		}
		reject(400, "invalid_grant")
		return
	}
	access := rg.Access()
	if v.Has("scope") {
		access.Scopes = requestedScopes(v.Get("scope"), rg.Scopes)
		if access.Scopes == nil {
			reject(400, "invalid_scope")
			return
		}
	}
	if _, err := c.target(v, entry, rg.Audience); err != nil {
		reject(400, "invalid_target")
		return
	}
	if err := h.BoundRefresh(r.Context(), string(rg.SessionRef), access, rg.OfflineSurvivesLogout); err != nil {
		rejectGrant(w, err, "invalid_grant")
		return
	}
	rotation.Scopes = access.Scopes
	rotatedGrant, rotated, err := db.RotateRefresh(r.Context(), rotation)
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
		"expires_in":    max(0, min(599, int(time.Until(rotatedGrant.ExpiresAt)/time.Second))),
		"scope":         strings.Join(access.Scopes, " "),
		"refresh_token": newRefresh,
	})
}
