package authxly

import (
	"context"
	"time"

	"github.com/apus-run/authxly/internal/ledger"
)

type RevocationPage = ledger.RevocationPage

// BackChannelLogoutEventURI is the required OpenID Connect Back-Channel Logout 1.0
// events claim key.
const BackChannelLogoutEventURI = ledger.BackChannelLogoutEventURI

// LogoutJob describes one pending RP back-channel logout notification.
// EventID is stable across retries so the RP can deduplicate by jti.
type LogoutJob = ledger.LogoutJob

// ErrNoLogoutTarget marks an intentionally skipped notification, not a failed delivery.
var ErrNoLogoutTarget = ledger.ErrNoLogoutTarget

// NotifyLogout delivers one back-channel logout notification to an RP.
type NotifyLogout = ledger.NotifyLogout

// LogoutDeliveryReport summarizes one DeliverLogoutJobs pass.
type LogoutDeliveryReport = ledger.LogoutDeliveryReport

// BackChannelLogoutClaims represents the standard JWT claim set of an OIDC
// Back-Channel Logout 1.0 logout_token.
type BackChannelLogoutClaims = ledger.BackChannelLogoutClaims

// SessionID derives a deterministic pairwise opaque sid bound to (issuer, clientID, sessionRef).
// It never exposes the host's raw SessionRef to relying parties.
func SessionID(issuer, clientID, sessionRef string) string {
	return ledger.SessionID(issuer, clientID, sessionRef)
}

// ValidateLogoutTokenClaims verifies an OIDC Back-Channel Logout 1.0 logout_token
// claim set against issuer, clientID, current time, and allowed clockSkew.
func ValidateLogoutTokenClaims(claims BackChannelLogoutClaims, issuer, clientID string, now time.Time, clockSkew time.Duration) error {
	return ledger.ValidateLogoutTokenClaims(claims, issuer, clientID, now, clockSkew)
}

// DefaultConsentTTL is used when Dependencies.Browser.Consents is enabled and ConsentTTL is unset.
const DefaultConsentTTL = ledger.DefaultConsentTTL

// ConsentKey identifies one remembered consent scope set bound to a specific
// subject, client, client revision, and audience.
type ConsentKey = ledger.ConsentKey

// RememberedConsent records previously granted scopes and their expiration time.
type RememberedConsent = ledger.RememberedConsent

// ConsentStore persists remembered user consents keyed by subject, client,
// client revision, and audience.
type ConsentStore = ledger.ConsentStore

// Observation uses bounded labels only. It never contains request paths,
// client or subject IDs, storage keys, event payloads, or error strings.
type Observation = ledger.Observation

// RetryPolicy controls per-item delays for events and logout work.
// Only events are moved to dead letters. MaxAttempts includes
// the first attempt. Zero values select 5 attempts, 1 second and 1 minute.
type RetryPolicy = ledger.RetryPolicy

// OutboxStatus counts queued events, including leased or deferred ones.
type OutboxStatus = ledger.OutboxStatus

// DeadLetter omits the consumer's error, which may contain sensitive data.
type DeadLetter = ledger.DeadLetter

// AppendEvent implements Tx.AppendEvent for stores using the built-in outbox.
// It writes through the supplied transaction so workers see committed events only.
func AppendEvent(c context.Context, t Tx, e Event) error {
	return ledger.AppendEvent(c, t, e)
}

// Checkpoint advances a quiesced namespace. Pin next independently of backups.
// Never auto-initialize on startup. Use a fresh random identifier per cut.
func Checkpoint(c context.Context, s Store, previous, next string) error {
	return ledger.Checkpoint(c, s, previous, next)
}

// Ready checks an externally supplied checkpoint. A mismatch never repairs itself.
func Ready(c context.Context, s Store, expected string) error {
	return ledger.Ready(c, s, expected)
}

// ReadyCheck performs a read-only readiness check against store and any additional
// host checks (such as signing key availability) without creating grants.
// For deployment checkpoint gating, use Ready(ctx, store, expected).
func ReadyCheck(c context.Context, store Store, checks ...func(context.Context) error) error {
	return ledger.ReadyCheck(c, store, checks...)
}

// WorkerConfig enables each delivery queue by supplying its callback.
// Cleanup always runs. Callbacks must be idempotent and honor cancellation.
// Run may invoke callbacks for different queues concurrently.
type WorkerConfig = ledger.WorkerConfig

// Worker runs maintenance for a single tenant. Construction starts no goroutines.
type Worker = ledger.Worker

type WorkReport = ledger.WorkReport
