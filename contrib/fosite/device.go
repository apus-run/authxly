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

func (c Config) beginDeviceAuth(w http.ResponseWriter, r *http.Request, db ax.Ledger, h Dependencies) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	reject := oauthErrorWriter(w)
	v, err := readOAuthForm(w, r)
	if err != nil {
		reject(400, "invalid_request")
		return
	}
	entry, status, errCode := c.formClient(r, v)
	if status != 0 {
		reject(status, errCode)
		return
	}
	for k, vals := range v {
		if len(vals) != 1 || (k != "scope" && (!entry.Public || k != "client_id")) {
			reject(400, "invalid_request")
			return
		}
	}
	rawScope := v.Get("scope")
	if rawScope == "" {
		reject(400, "invalid_scope")
		return
	}
	scopes := strings.Split(rawScope, " ")
	seen := make(map[string]bool, len(scopes))
	for _, sc := range scopes {
		if sc == "" || seen[sc] || !slices.Contains(entry.Scopes, sc) {
			reject(400, "invalid_scope")
			return
		}
		seen[sc] = true
	}
	deviceCode := random()
	userCode, err := ax.GenerateUserCode()
	if err != nil {
		reject(503, "temporarily_unavailable")
		return
	}
	if err := db.BeginDevice(r.Context(), digest(deviceCode), userCode, entry.ID, c.Audience, scopes, h.Device.Lifetime(), h.Device.PollInterval()); err != nil {
		if errors.Is(err, ax.ErrDenied) {
			reject(400, "invalid_request")
			return
		}
		reject(503, "temporarily_unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"device_code":               deviceCode,
		"user_code":                 userCode,
		"verification_uri":          h.Device.VerificationURI,
		"verification_uri_complete": h.Device.VerificationURI + "?user_code=" + url.QueryEscape(userCode),
		"expires_in":                int64(h.Device.Lifetime() / time.Second),
		"interval":                  int64(h.Device.PollInterval() / time.Second),
	})
}

func (c Config) pollDevice(w http.ResponseWriter, r *http.Request, db ax.Ledger, h Dependencies, v url.Values) {
	reject := oauthErrorWriter(w)
	entry, status, errCode := c.formClient(r, v)
	if status != 0 {
		reject(status, errCode)
		return
	}
	for k, vals := range v {
		if len(vals) != 1 || (k != "grant_type" && k != "device_code" && (!entry.Public || k != "client_id")) {
			reject(400, "invalid_request")
			return
		}
	}
	rawCode := v.Get("device_code")
	if rawCode == "" {
		reject(400, "invalid_request")
		return
	}
	accessTok := random()
	res, err := db.PollDevice(r.Context(), digest(rawCode), entry.ID, digest(accessTok), h.Device.TokenTTL())
	if err != nil {
		reject(503, "temporarily_unavailable")
		return
	}
	switch res.Status {
	case ax.DevicePending:
		reject(400, string(ax.DevicePending))
	case ax.DeviceSlowDown:
		reject(400, string(ax.DeviceSlowDown))
	case ax.DeviceAccessDenied:
		reject(400, string(ax.DeviceAccessDenied))
	case ax.DeviceExpired:
		reject(400, string(ax.DeviceExpired))
	case ax.DeviceApproved:
		var rec record
		var scopeStr string
		if json.Unmarshal(res.Payload, &rec) == nil && len(rec.Code.Scopes) > 0 {
			if err := h.Bound(r.Context(), res.SessionRef, ax.Access{Subject: res.Subject, ClientID: entry.ID, Audience: c.Audience, Scopes: rec.Code.Scopes}); err != nil {
				_ = db.RevokeToken(r.Context(), digest(accessTok), func([]byte) bool { return true })
				if errors.Is(err, ax.ErrDenied) {
					reject(400, string(ax.DeviceAccessDenied))
					return
				}
				reject(503, "temporarily_unavailable")
				return
			}
			scopeStr = strings.Join(rec.Code.Scopes, " ")
		}
		out := map[string]any{
			"access_token": accessTok,
			"token_type":   "Bearer",
			"expires_in":   int64(h.Device.TokenTTL() / time.Second),
		}
		if scopeStr != "" {
			out["scope"] = scopeStr
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	default:
		reject(400, string(ax.DeviceExpired))
	}
}
