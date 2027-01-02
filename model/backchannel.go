package model

import (
	"context"
	"errors"
)

// BackChannelLogoutEventURI is the required OpenID Connect Back-Channel Logout 1.0
// events claim key.
const BackChannelLogoutEventURI = "http://schemas.openid.net/event/backchannel-logout"

// LogoutJob describes one pending RP back-channel logout notification.
// EventID is stable across retries so the RP can deduplicate by jti.
type LogoutJob struct {
	EventID    string
	ClientID   ClientID
	SessionRef SessionRef
	Subject    SubjectID
	SID        string
}

// ErrNoLogoutTarget marks an intentionally skipped notification, not a failed delivery.
var ErrNoLogoutTarget = errors.New("authxly: no logout target")

// NotifyLogout delivers one back-channel logout notification to an RP.
type NotifyLogout func(context.Context, LogoutJob) error

// LogoutDeliveryReport summarizes one DeliverLogoutJobs pass.
type LogoutDeliveryReport struct {
	Delivered int
	Skipped   int
	Failed    int
}

// BackChannelLogoutClaims represents the standard JWT claim set of an OIDC
// Back-Channel Logout 1.0 logout_token.
type BackChannelLogoutClaims struct {
	Issuer   string         `json:"iss"`
	Subject  string         `json:"sub,omitempty"`
	Audience any            `json:"aud"`
	IssuedAt int64          `json:"iat"`
	Expires  int64          `json:"exp,omitempty"`
	JTI      string         `json:"jti"`
	SID      string         `json:"sid,omitempty"`
	Nonce    string         `json:"nonce,omitempty"`
	Events   map[string]any `json:"events"`
}
