package model

import (
	"time"
)

const (
	defaultOnlineRefreshTTL  = 24 * time.Hour
	defaultOfflineRefreshTTL = 30 * 24 * time.Hour
)

// RefreshConfig enables refresh_token issuance, single-use rotation, and family revocation.
// When nil on Tokens, refresh_token is disabled and omitted from discovery metadata.
type RefreshConfig struct {
	// OnlineTTL is the maximum lifetime for session-bound refresh tokens (default 24h).
	OnlineTTL time.Duration
	// OfflineTTL is the maximum lifetime for offline_access refresh tokens (default 30 days).
	OfflineTTL time.Duration
	// OfflineSurvivesLogout controls whether offline_access refresh tokens and their
	// derived access tokens remain valid after central session logout (RevokeSession / EndSession).
	// Online refresh tokens are always invalidated by central logout.
	OfflineSurvivesLogout bool
}

// TTL returns the configured refresh family lifetime for online or offline_access grants.
func (c *RefreshConfig) TTL(offline bool) time.Duration {
	if offline {
		if c != nil && c.OfflineTTL > 0 {
			return c.OfflineTTL
		}
		return defaultOfflineRefreshTTL
	}
	if c != nil && c.OnlineTTL > 0 {
		return c.OnlineTTL
	}
	return defaultOnlineRefreshTTL
}
