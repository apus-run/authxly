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
	payload, err := p.cfg.marshalAccess(ax.GrantTypeDeviceCode, ax.Access{
		Subject: subject, ClientID: d.ClientID, Audience: d.Audience, Scopes: d.Scopes,
	}, "")
	if err != nil {
		return false, err
	}
	return p.db.ApproveDevice(ctx, userCode, subject, sessionRef, payload)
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
	var scopes []string
	var proofRejected bool
	check := func(status ax.DeviceStatus, ref string, access ax.Access, payload []byte) error {
		// A public client must also present a live device code before
		// the replay store is touched.
		if !c.consumeProof(w, r, db, h) {
			proofRejected = true
			return ax.ErrDenied
		}
		if status != ax.DeviceApproved {
			return nil
		}
		var rec record
		if json.Unmarshal(payload, &rec) != nil || !c.validRecord(rec) || rec.GrantType != ax.GrantTypeDeviceCode ||
			rec.ClientID != access.ClientID || rec.Audience != access.Audience || rec.Code.Subject != access.Subject ||
			!slices.Equal(rec.Code.Scopes, access.Scopes) || !entry.allowsScopes(access.Scopes) {
			return ax.ErrDenied
		}
		scopes = access.Scopes
		return h.Bound(r.Context(), ref, access)
	}
	res, err := db.PollDeviceChecked(r.Context(), digest(rawCode), entry.ID, digest(accessTok), h.Device.TokenTTL(), check)
	if proofRejected {
		return
	}
	if err != nil {
		if errors.Is(err, ax.ErrDenied) && !errors.Is(err, ax.ErrCommitUnknown) {
			reject(400, string(ax.DeviceAccessDenied))
		} else {
			reject(503, "temporarily_unavailable")
		}
		return
	}
	switch res.Status {
	case ax.DevicePending, ax.DeviceSlowDown, ax.DeviceAccessDenied, ax.DeviceExpired:
		reject(400, string(res.Status))
	case ax.DeviceApproved:
		jsonout(w, map[string]any{
			"access_token": accessTok,
			"token_type":   "Bearer",
			"expires_in":   int64(h.Device.TokenTTL() / time.Second),
			"scope":        strings.Join(scopes, " "),
		})
	default:
		reject(400, string(ax.DeviceExpired))
	}
}
