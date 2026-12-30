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
)

// ApproveDevice binds a server-side device request to the authenticated
// user after the host has displayed and confirmed the requested access.
func (p *Provider) ApproveDevice(ctx context.Context, userCode, subject, sessionRef string) (bool, error) {
	d, found, err := p.db.LookupDeviceByUserCode(ctx, userCode)
	if err != nil || !found {
		return false, err
	}
	if d.Audience != p.cfg.Audience {
		return false, ax.ErrDenied
	}
	return p.db.ApproveDevice(ctx, userCode, subject, sessionRef)
}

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
	if !slices.Contains(entry.GrantTypes, ax.GrantTypeDeviceCode) {
		reject(400, "unauthorized_client")
		return
	}
	for k, vals := range v {
		if len(vals) != 1 || (k != "scope" && (!entry.Public || k != "client_id")) {
			reject(400, "invalid_request")
			return
		}
	}
	scopes := requestedScopes(v.Get("scope"), entry.Scopes)
	if scopes == nil {
		reject(400, "invalid_scope")
		return
	}
	deviceCode := random()
	userCode, err := ax.GenerateUserCode()
	if err != nil {
		reject(503, "temporarily_unavailable")
		return
	}
	if err := db.BeginDevice(r.Context(), digest(deviceCode), userCode, entry, c.Audience, scopes, h.Extensions.Device.Lifetime(), h.Extensions.Device.PollInterval()); err != nil {
		rejectGrant(w, err, "invalid_request")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"device_code":               deviceCode,
		"user_code":                 userCode,
		"verification_uri":          h.Extensions.Device.VerificationURI,
		"verification_uri_complete": h.Extensions.Device.VerificationURI + "?user_code=" + url.QueryEscape(userCode),
		"expires_in":                int64(h.Extensions.Device.Lifetime() / time.Second),
		"interval":                  int64(h.Extensions.Device.PollInterval() / time.Second),
	})
}

func (c Config) pollDevice(w http.ResponseWriter, r *http.Request, db ax.Ledger, h Dependencies, v url.Values) {
	reject := oauthErrorWriter(w)
	entry, status, errCode := c.formClient(r, v)
	if status != 0 {
		reject(status, errCode)
		return
	}
	if !slices.Contains(entry.GrantTypes, ax.GrantTypeDeviceCode) {
		reject(400, "unauthorized_client")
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
	denial := string(ax.DeviceAccessDenied)
	check := func(status ax.DeviceStatus, g ax.Grant) error {
		// A public client must also present a live device code before
		// the replay store is touched.
		if err := c.consumeProof(r, db, h); err != nil {
			denial = "invalid_dpop_proof"
			return err
		}
		if status != ax.DeviceApproved {
			return nil
		}
		if g.GrantType != ax.GrantTypeDeviceCode || g.ClientRevision != entry.Revision || g.Audience != c.Audience {
			return ax.ErrDenied
		}
		return h.Bound(r.Context(), string(g.SessionRef), g.Access())
	}
	res, err := db.PollDeviceChecked(r.Context(), digest(rawCode), entry.ID, digest(accessTok), h.Extensions.Device.TokenTTL(), check)
	if err != nil {
		rejectGrant(w, err, denial)
		return
	}
	switch res.Status {
	case ax.DevicePending, ax.DeviceSlowDown, ax.DeviceAccessDenied, ax.DeviceExpired:
		reject(400, string(res.Status))
	case ax.DeviceApproved:
		jsonout(w, map[string]any{
			"access_token": accessTok,
			"token_type":   "Bearer",
			"expires_in":   int64(h.Extensions.Device.TokenTTL() / time.Second),
			"scope":        strings.Join(res.Grant.Scopes, " "),
		})
	default:
		reject(400, string(ax.DeviceExpired))
	}
}
