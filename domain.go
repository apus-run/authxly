package authxly

import (
	"context"
	"crypto"
	"net/url"
	"time"

	"github.com/apus-run/authxly/internal/ledger"
)

// ValidRedirectURI validates a registered or requested redirect URI.
// Confidential clients (public == false) must use HTTPS with a non-empty host.
// Public clients (public == true) additionally allow RFC 8252 native loopback
// IP literals (127.0.0.1 or ::1 over http) and reverse-DNS private-use custom
// URI schemes (e.g. com.example.app:/callback).
// Fragments, userinfo, control/space characters, and reserved OAuth response
// query parameter names are always rejected.
func ValidRedirectURI(raw string, public bool) bool {
	return ledger.ValidRedirectURI(raw, public)
}

// MatchRedirectURI checks whether requested matches a registered redirect URI.
// Exact string equality is required except for public client RFC 8252 loopback
// registrations with no explicit port, where any valid ephemeral port (1..65535)
// on the exact same IP literal, path, and query is permitted.
func MatchRedirectURI(registered, requested string, public bool) bool {
	return ledger.MatchRedirectURI(registered, requested, public)
}

// MinClientSecretBytes is the minimum byte length required for confidential
// OAuth 2.0 client secrets.
const MinClientSecretBytes = ledger.MinClientSecretBytes

// ClientSecret stores one hashed client credential with an optional expiry
// window for zero-downtime secret rotation. Never store plaintext secrets here.
type ClientSecret = ledger.ClientSecret

// HashClientSecret produces a salted HMAC-SHA256 verifier ("s256$<salt>$<mac>")
// for a high-entropy confidential client secret of at least MinClientSecretBytes.
func HashClientSecret(secret string) (string, error) {
	return ledger.HashClientSecret(secret)
}

// VerifyClientSecret verifies secret against an encoded hash produced by
// HashClientSecret using constant-time comparison.
func VerifyClientSecret(secret, encodedHash string) bool {
	return ledger.VerifyClientSecret(secret, encodedHash)
}

// VerifyClientSecrets verifies secret against a set of hashed credentials for
// overlap rotation. Credentials with a non-zero ExpiresAt expire strictly when
// now is equal to or after ExpiresAt (SPEC A26).
func VerifyClientSecrets(secret string, creds []ClientSecret, now time.Time) bool {
	return ledger.VerifyClientSecrets(secret, creds, now)
}

// GrantTypeDeviceCode is the RFC 8628 OAuth 2.0 Device Authorization Grant type.
const GrantTypeDeviceCode = ledger.GrantTypeDeviceCode

// DeviceConfig enables the RFC 8628 Device Authorization Grant when non-nil on
// Dependencies. When nil, device endpoints and grant type are disabled and
// omitted from discovery metadata.
type DeviceConfig = ledger.DeviceConfig

// DeviceStatus represents the RFC 8628 polling state of a device request.
type DeviceStatus = ledger.DeviceStatus

// DeviceState is the read-only metadata returned to the host verification UI
// when looking up a user_code. It intentionally omits the device_code.
type DeviceState = ledger.DeviceState

// GenerateUserCode generates an RFC 8628 §6.1 unambiguous 8-character uppercase
// consonant user code formatted as "XXXX-XXXX" (over 25 billion combinations).
func GenerateUserCode() (string, error) {
	return ledger.GenerateUserCode()
}

// NormalizeUserCode canonicalizes user-entered device codes by uppercasing and
// stripping spaces and hyphens. Returns "" if the result is not a valid 8-char
// code from the unambiguous alphabet.
func NormalizeUserCode(raw string) string {
	return ledger.NormalizeUserCode(raw)
}

const (
	DevicePending      = ledger.DevicePending
	DeviceSlowDown     = ledger.DeviceSlowDown
	DeviceAccessDenied = ledger.DeviceAccessDenied
	DeviceExpired      = ledger.DeviceExpired
	DeviceApproved     = ledger.DeviceApproved
)

// DPoPConfig controls RFC 9449 proof validation at the Fosite token endpoint.
// RequireDPoP requires a proof on the request. It does not bind access or
// refresh tokens to the proof key. Discovery omits DPoP support.
type DPoPConfig = ledger.DPoPConfig

// DPoPVerifyInput contains the HTTP request context and options required to
// verify an RFC 9449 DPoP proof JWT.
type DPoPVerifyInput = ledger.DPoPVerifyInput

// DPoPProof is the verified metadata extracted from a valid RFC 9449 proof.
type DPoPProof = ledger.DPoPProof

// DPoPThumbprint computes the RFC 7638 SHA-256 JWK thumbprint (base64url
// without padding) for an *ecdsa.PublicKey (P-256), ed25519.PublicKey, or
// *rsa.PublicKey (>= 2048 bits).
func DPoPThumbprint(pub crypto.PublicKey) (string, error) {
	return ledger.DPoPThumbprint(pub)
}

// VerifyDPoPProof validates an RFC 9449 DPoP proof JWT using only the Go
// standard library: typ=dpop+jwt, asymmetric alg whitelist (ES256/EdDSA/RS256),
// public-only embedded JWK, cryptographic signature, htm/htu/jti/iat bounds,
// optional ath access token hash binding, and optional nonce binding.
func VerifyDPoPProof(in DPoPVerifyInput) (DPoPProof, error) {
	return ledger.VerifyDPoPProof(in)
}

// TokenExchangeRequest describes a verified RFC 8693 token exchange request
// passed to the host AllowExchange policy hook.
type TokenExchangeRequest = ledger.TokenExchangeRequest

// TokenExchangeDecision is the host policy outcome for one token exchange.
type TokenExchangeDecision = ledger.TokenExchangeDecision

// AllowExchange authorizes an RFC 8693 token exchange request.
// Return (decision, true, nil) to allow, (zero, false, nil) to deny, or
// (zero, false, err) on an operational dependency failure.
type AllowExchange = ledger.AllowExchange

// ExchangeConfig enables the RFC 8693 OAuth 2.0 Token Exchange grant when
// non-nil on Dependencies. When nil, token exchange is disabled and omitted
// from discovery metadata.
type ExchangeConfig = ledger.ExchangeConfig

// ParentRef links an exchange to the exact source credential. Only the
// immediate actor is stored. Earlier actors come from the verified lineage.
type ParentRef = ledger.ParentRef

// Actor describes delegation for introspection. Older entries are audit data.
type Actor = ledger.Actor

const (
	GrantTypeTokenExchange = ledger.GrantTypeTokenExchange
	TokenTypeAccessToken   = ledger.TokenTypeAccessToken
	TokenTypeRefreshToken  = ledger.TokenTypeRefreshToken
	TokenTypeIDToken       = ledger.TokenTypeIDToken
	TokenTypeJWT           = ledger.TokenTypeJWT
)

// ParseIssuer accepts a canonical HTTPS origin with an optional path of
// unreserved ASCII segments. No trailing slash, escapes, query or fragment.
// Use a separate Store namespace for every issuer.
func ParseIssuer(raw string) (*url.URL, error) {
	return ledger.ParseIssuer(raw)
}

// PARRequestURIPrefix is the standard RFC 9126 §2.2 request_uri URN prefix.
const PARRequestURIPrefix = ledger.PARRequestURIPrefix

// PARConfig enables RFC 9126 Pushed Authorization Requests when non-nil on
// Dependencies. When nil, the /par endpoint is disabled and omitted from
// discovery metadata.
type PARConfig = ledger.PARConfig

// RefreshConfig enables refresh_token issuance, single-use rotation, and family revocation.
// When nil on Dependencies, refresh_token is disabled and omitted from discovery metadata.
type RefreshConfig = ledger.RefreshConfig

type ClientID = ledger.ClientID

type GrantID = ledger.GrantID

type SubjectID = ledger.SubjectID

type SessionRef = ledger.SessionRef

type FamilyID = ledger.FamilyID

type GrantType = ledger.GrantType

// Client is a versioned registration without credentials. Public selects
// unauthenticated clients. Confidential clients use client_secret_basic.
// Use Allows to check a grant type, audience and scope set. MatchesRedirect
// checks a registered redirect URI. See ExampleClient for a local registration.
type Client = ledger.Client

// ClientRegistry is the single source of registration and credential decisions.
// Client returns ErrNotFound for an absent client. Every change needs a new revision.
type ClientRegistry = ledger.ClientRegistry

// StaticClient is constructor input only. Secrets are never returned by Client.
type StaticClient = ledger.StaticClient

// StaticClients is an immutable directory shared by the two adapters.
type StaticClients = ledger.StaticClients

// NewStaticClients rejects empty grant lists, duplicate IDs and invalid credentials.
func NewStaticClients(entries ...StaticClient) (*StaticClients, error) {
	return ledger.NewStaticClients(entries...)
}

const (
	GrantTypeAuthorizationCode = ledger.GrantTypeAuthorizationCode
	GrantTypeRefreshToken      = ledger.GrantTypeRefreshToken
	GrantTypeClientCredentials = ledger.GrantTypeClientCredentials
)

// ErrCommitUnknown means the store cannot determine whether the write committed.
// Never replay issuance or release a credential on this error.
var ErrCommitUnknown = ledger.ErrCommitUnknown

// IsDenied reports a definitive rejection. A commit failure may wrap
// ErrDenied but must still be handled as an unknown outcome.
func IsDenied(err error) bool {
	return ledger.IsDenied(err)
}

// Event represents a persisted protocol outbox event.
// It carries only opaque references and never raw tokens, secrets, or form bodies.
type Event = ledger.Event

// Deliver consumes one outbox event. Consumers must deduplicate by Event.ID.
type Deliver = ledger.Deliver

// Identity represents the authenticated host user and session binding.
// Supply Subject, SessionRef and the original AuthTime. ReauthenticatedFor
// names the interaction that caused a fresh authentication. ACR and AMR
// carry the host's authentication context and methods.
type Identity = ledger.Identity

type SessionStatus = ledger.SessionStatus

type StatusFunc = ledger.StatusFunc

// Access describes an authorization decision tuple.
type Access = ledger.Access

// Decision limits the request to Scopes. An empty result denies access.
// Reason is for host diagnostics only and is never sent to the client.
type Decision = ledger.Decision

type Policy = ledger.Policy

type DecisionFunc = ledger.DecisionFunc

// PolicyFunc adapts an all-or-nothing policy.
type PolicyFunc = ledger.PolicyFunc

// Profile holds optional OIDC identity claims released according to granted scopes.
// Protocol-reserved claims (such as sub) are always controlled by the provider.
type Profile struct {
	Name          string
	Email         string
	EmailVerified *bool // nil indicates unknown and is omitted
}

// ReadProfile returns optional identity claims for the subject, client, and granted scopes.
type ReadProfile func(ctx context.Context, subject, clientID string, grantedScopes []string) (Profile, error)

// LogoutConfirmation contains display fields and one-use form values for POST /logout.
type LogoutConfirmation struct {
	Action                      string // issuer-prefixed form target without query parameters
	ID, CSRF, ClientID, Subject string
	PostLogoutRedirectURI       string
	State                       string
}

// EndSession terminates the exact host session identified by sessionRef.
// Implementations must be idempotent and never revoke other sessions.
type EndSession = ledger.EndSession

// ServiceIdentity identifies a non-interactive client_credentials grant request.
// It carries no human subject or browser session.
type ServiceIdentity = ledger.ServiceIdentity

// AllowService authorizes a machine-to-machine client_credentials request.
// Return (true, nil) to allow, (false, nil) to deny, or (false, err) on dependency failure.
type AllowService = ledger.AllowService

var (
	ErrInvalid   = ledger.ErrInvalid
	ErrDenied    = ledger.ErrDenied
	ErrNotFound  = ledger.ErrNotFound
	ErrDuplicate = ledger.ErrDuplicate
	ErrConflict  = ledger.ErrConflict
)

const (
	EventInteractionStarted      = ledger.EventInteractionStarted
	EventGrantApproved           = ledger.EventGrantApproved
	EventGrantDenied             = ledger.EventGrantDenied
	EventCodeExchanged           = ledger.EventCodeExchanged
	EventCodeReused              = ledger.EventCodeReused
	EventTokenRevoked            = ledger.EventTokenRevoked
	EventGrantRevoked            = ledger.EventGrantRevoked
	EventSessionLogoutPending    = ledger.EventSessionLogoutPending
	EventSessionEnded            = ledger.EventSessionEnded
	EventClientGrantsRevoked     = ledger.EventClientGrantsRevoked
	EventClientDisabled          = ledger.EventClientDisabled
	EventServiceTokenIssued      = ledger.EventServiceTokenIssued
	EventRefreshIssued           = ledger.EventRefreshIssued
	EventRefreshRotated          = ledger.EventRefreshRotated
	EventRefreshReused           = ledger.EventRefreshReused
	EventRefreshRevoked          = ledger.EventRefreshRevoked
	EventConsentSaved            = ledger.EventConsentSaved
	EventConsentRevoked          = ledger.EventConsentRevoked
	EventBackChannelLogoutSent   = ledger.EventBackChannelLogoutSent
	EventBackChannelLogoutFailed = ledger.EventBackChannelLogoutFailed
	EventDeviceStarted           = ledger.EventDeviceStarted
	EventDeviceApproved          = ledger.EventDeviceApproved
	EventDeviceDenied            = ledger.EventDeviceDenied
	EventTokenExchanged          = ledger.EventTokenExchanged
	EventPARCreated              = ledger.EventPARCreated
)

// Endpoint identifies an operation independently of its URL and HTTP method.
type Endpoint = ledger.Endpoint

const (
	EndpointAuthorize   = ledger.EndpointAuthorize
	EndpointToken       = ledger.EndpointToken
	EndpointDiscovery   = ledger.EndpointDiscovery
	EndpointJWKS        = ledger.EndpointJWKS
	EndpointUserInfo    = ledger.EndpointUserInfo
	EndpointIntrospect  = ledger.EndpointIntrospect
	EndpointRevoke      = ledger.EndpointRevoke
	EndpointDevice      = ledger.EndpointDevice
	EndpointPAR         = ledger.EndpointPAR
	EndpointLogout      = ledger.EndpointLogout
	EndpointInteraction = ledger.EndpointInteraction
	EndpointCallback    = ledger.EndpointCallback
)

// Check requires every scope, including at redemption and token use.
func Check(ctx context.Context, p Policy, a Access) error {
	return ledger.Check(ctx, p, a)
}

// Decide validates the requested scopes and accepts only a nonempty subset.
func Decide(ctx context.Context, p Policy, a Access) (Decision, error) {
	return ledger.Decide(ctx, p, a)
}

// WithSession checks the active session before evaluating the policy.
func WithSession(next Policy, status SessionStatus, ref string) Policy {
	return ledger.WithSession(next, status, ref)
}

// AllOf intersects decisions about the same original request.
func AllOf(policies ...Policy) Policy {
	return ledger.AllOf(policies...)
}

// Denial carries only a bounded diagnostic for host logs. Never send it to clients.
type Denial = ledger.Denial
type Reason = ledger.Reason

const (
	ReasonScopeDenied      = ledger.ReasonScopeDenied
	ReasonSessionInactive  = ledger.ReasonSessionInactive
	ReasonClientChanged    = ledger.ReasonClientChanged
	ReasonReauthentication = ledger.ReasonReauthentication
	ReasonExpired          = ledger.ReasonExpired
)
