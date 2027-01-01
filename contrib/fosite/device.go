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
	"github.com/apus-run/authxly/internal/check"
	"github.com/apus-run/authxly/internal/protocol"
	"github.com/apus-run/authxly/model"
)

// Devices serves the host verification page independently of the HTTP handler.
type Devices struct {
	db          protocol.Engine
	audience    string
	resources   []string
	status      ax.SessionStatus
	policy      ax.Policy
	allowLookup func(context.Context) error
}

func NewDevices(a *ax.Authority, cfg Config) (*Devices, error) {
	c, h, err := bind(a, cfg)
	if err != nil {
		return nil, err
	}
	if h.Extensions.Device == nil || !ax.ValidRedirectURI(h.Extensions.Device.VerificationURI, false) || check.Nil(h.Store) || check.Nil(h.Browser.Policy) || check.Nil(h.Browser.Status) {
		return nil, ax.ErrInvalid
	}

	return &Devices{
		db:          h.Engine(),
		audience:    c.Audience,
		resources:   h.Resources,
		policy:      h.Browser.Policy,
		status:      h.Browser.Status,
		allowLookup: h.Extensions.Device.AllowLookup,
	}, nil
}

// DeviceDecision records the authenticated user and the nonempty scopes they selected.
type DeviceDecision struct {
	UserCode  string
	RequestID model.DeviceRequestID
	Identity  ax.Identity
	Scopes    []string
}

// Lookup returns a pending offer. Preserve its RequestID across the user's
// decision so a reassigned user code cannot select a different device.
func (d *Devices) Lookup(ctx context.Context, userCode string) (ax.DeviceState, bool, error) {
	req, ok, err := d.lookup(ctx, userCode)
	return req.DeviceState, ok, err
}

func (d *Devices) lookup(ctx context.Context, userCode string) (protocol.DeviceRequest, bool, error) {
	if d.allowLookup != nil {
		if err := d.allowLookup(ctx); err != nil {
			return protocol.DeviceRequest{}, false, err
		}
	}
	state, ok, err := d.db.LookupDeviceByUserCode(ctx, userCode)
	if ok && state.Audience != d.audience && !slices.Contains(d.resources, state.Audience) {
		return protocol.DeviceRequest{}, false, ax.ErrDenied
	}
	return state, ok, err
}

func (d *Devices) Approve(ctx context.Context, in DeviceDecision) error {
	state, ok, err := d.lookup(ctx, in.UserCode)
	if err != nil {
		return err
	}
	who := in.Identity
	if !ok || state.RequestID != in.RequestID || !who.SatisfiesAuth("", false, nil, time.Now()) {
		return ax.ErrDenied
	}
	scopes := slices.Clone(in.Scopes)
	if !model.ScopeSubset(scopes, state.Scopes) {
		return &ax.Denial{Reason: ax.ReasonScopeDenied}
	}
	policy := ax.WithSession(d.policy, d.status, who.SessionRef)
	a := ax.Access{Subject: who.Subject, ClientID: state.ClientID, ClientRevision: state.ClientRevision, Audience: state.Audience, Scopes: state.Scopes}
	offer, err := ax.Decide(ctx, policy, a)
	if err != nil {
		return err
	}
	if !model.ScopeSubset(scopes, offer.Scopes) {
		return &ax.Denial{Reason: ax.ReasonScopeDenied}
	}
	if !slices.Equal(scopes, state.Scopes) {
		a.Scopes = scopes
		if err := ax.Check(ctx, policy, a); err != nil {
			return err
		}
	}
	return d.db.DecideDevice(ctx, state, &who, scopes)
}

func (d *Devices) Deny(ctx context.Context, userCode string, requestID model.DeviceRequestID) error {
	state, ok, err := d.lookup(ctx, userCode)
	if err != nil {
		return err
	}
	if !ok || state.RequestID != requestID {
		return ax.ErrDenied
	}
	return d.db.DecideDevice(ctx, state, nil, nil)
}

func (c providerConfig) beginDeviceAuth(w http.ResponseWriter, r *http.Request, db protocol.Engine, h protocol.Host) {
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
		if k == "resource" {
			continue
		}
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
	target, err := c.target(v, entry, "")
	if err != nil {
		reject(400, "invalid_target")
		return
	}
	deviceCode := random()
	userCode, err := ax.GenerateUserCode()
	if err != nil {
		reject(503, "temporarily_unavailable")
		return
	}
	if err := db.BeginDevice(r.Context(), digest(deviceCode), userCode, entry, target, scopes, h.Extensions.Device.Lifetime(), h.Extensions.Device.PollInterval()); err != nil {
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

func (c providerConfig) pollDevice(w http.ResponseWriter, r *http.Request, db protocol.Engine, h protocol.Host, v url.Values) {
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
		if k == "resource" {
			continue
		}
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
		if _, err := c.target(v, entry, g.Audience); err != nil {
			denial = "invalid_target"
			return ax.ErrDenied
		}
		// A public client must also present a live device code before
		// the replay store is touched.
		if err := c.consumeProof(r, db, h); err != nil {
			denial = "invalid_dpop_proof"
			return err
		}
		if status != ax.DeviceApproved {
			return nil
		}
		if g.GrantType != ax.GrantTypeDeviceCode || g.ClientRevision != entry.Revision {
			return ax.ErrDenied
		}
		return h.Bound(r.Context(), string(g.SessionRef), g.Access())
	}
	res, err := db.PollDeviceChecked(r.Context(), digest(rawCode), string(entry.ID), digest(accessTok), h.Extensions.Device.TokenTTL(), check)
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
