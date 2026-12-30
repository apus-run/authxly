package authxly

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"
)

// Core sentinel errors.
var (
	ErrInvalid   = errors.New("authxly: invalid input")
	ErrDenied    = errors.New("denied")
	ErrNotFound  = errors.New("key not found")
	ErrDuplicate = errors.New("authxly: duplicate record")
	ErrConflict  = errors.New("authxly: transaction or revision conflict")
)

// ErrCommitUnknown means the store cannot determine whether the write committed.
// Never replay issuance or release a credential on this error.
var ErrCommitUnknown = errors.New("authxly: commit outcome unknown")

// IsDenied reports a definitive rejection. A commit failure may wrap
// ErrDenied but must still be handled as an unknown outcome.
func IsDenied(err error) bool {
	return errors.Is(err, ErrDenied) && !errors.Is(err, ErrCommitUnknown)
}

// Standard transactional protocol event kinds (SPEC §10).
const (
	EventInteractionStarted      = "interaction.started"
	EventGrantApproved           = "grant.approved"
	EventGrantDenied             = "grant.denied"
	EventCodeExchanged           = "code.exchanged"
	EventCodeReused              = "code.reused"
	EventTokenRevoked            = "token.revoked"
	EventGrantRevoked            = "grant.revoked"
	EventSessionLogoutPending    = "session.logout_pending"
	EventSessionEnded            = "session.ended"
	EventClientDisabled          = "client.disabled"
	EventServiceTokenIssued      = "service_token.issued"
	EventRefreshIssued           = "refresh_token.issued"
	EventRefreshRotated          = "refresh_token.rotated"
	EventRefreshReused           = "refresh_token.reused"
	EventRefreshRevoked          = "refresh_token.revoked"
	EventConsentSaved            = "consent.saved"
	EventConsentRevoked          = "consent.revoked"
	EventBackChannelLogoutSent   = "backchannel_logout.sent"
	EventBackChannelLogoutFailed = "backchannel_logout.failed"
	EventDeviceStarted           = "device.started"
	EventDeviceApproved          = "device.approved"
	EventDeviceDenied            = "device.denied"
	EventTokenExchanged          = "token.exchanged"
	EventPARCreated              = "par.created"
)

// Event represents a persisted protocol outbox event.
// It carries only opaque references and never raw tokens, secrets, or form bodies.
type Event struct {
	ID, Issuer, Kind, Reference string
	OccurredAt                  time.Time
}

// Deliver consumes one outbox event. Consumers must deduplicate by Event.ID.
type Deliver func(context.Context, Event) error

// Decorator wraps one provider at assembly time. Its result must be concurrency safe.
type Decorator func(Provider) Provider

// Middleware wraps an http.Handler.
type Middleware func(http.Handler) http.Handler

// Identity represents the authenticated host user and session binding.
type Identity struct {
	Subject, SessionRef string
	ACR                 string
	AMR                 []string
	ReauthenticatedFor  string
	AuthTime            time.Time
}

// SatisfiesAuth reports whether the identity is authenticated and satisfies
// any force-reauthentication (prompt=login) or max_age constraint for interactionID.
func (i Identity) SatisfiesAuth(interactionID string, force bool, maxAge *time.Duration, now time.Time) bool {
	if i.Subject == "" || i.SessionRef == "" || i.AuthTime.IsZero() {
		return false
	}
	fresh := interactionID != "" && i.ReauthenticatedFor == interactionID
	if force || (maxAge != nil && *maxAge == 0) {
		return fresh
	}
	if maxAge != nil {
		if *maxAge < 0 {
			return false
		}
		if fresh {
			return true
		}
		return now.Sub(i.AuthTime) <= *maxAge
	}
	return true
}

type Current interface {
	Current(*http.Request) (Identity, error)
}

type CurrentFunc func(*http.Request) (Identity, error)

func (f CurrentFunc) Current(r *http.Request) (Identity, error) {
	if f == nil {
		return Identity{}, ErrDenied
	}
	return f(r)
}

type SessionStatus interface {
	Active(context.Context, string, string) (bool, error)
}

type StatusFunc func(context.Context, string, string) (bool, error)

func (f StatusFunc) Active(ctx context.Context, ref, sub string) (bool, error) {
	if f == nil {
		return false, ErrDenied
	}
	return f(ctx, ref, sub)
}

type SessionEnder interface {
	End(http.ResponseWriter, *http.Request, string) error
}

type SessionSource interface {
	Current
	SessionStatus
	SessionEnder
}

// Access describes an authorization decision tuple.
type Access struct {
	// ClientRevision pins a previously checked registration when supplied.
	ClientRevision              string
	Subject, ClientID, Audience string
	Scopes                      []string
}

// Decision limits the request to Scopes. An empty result denies access.
// Reason is for host diagnostics only and is never sent to the client.
type Decision struct {
	Scopes []string
	Reason string
}

type Policy interface {
	Decide(context.Context, Access) (Decision, error)
}

type DecisionFunc func(context.Context, Access) (Decision, error)

func (f DecisionFunc) Decide(c context.Context, a Access) (Decision, error) {
	if f == nil {
		return Decision{}, ErrDenied
	}
	return f(c, a)
}

// PolicyFunc adapts an all-or-nothing policy.
type PolicyFunc func(context.Context, Access) (bool, error)

func (f PolicyFunc) Decide(c context.Context, a Access) (Decision, error) {
	if f == nil {
		return Decision{}, ErrDenied
	}
	scopes := slices.Clone(a.Scopes)
	ok, err := f(c, a)
	if err != nil || !ok {
		return Decision{}, err
	}
	return Decision{Scopes: scopes}, nil
}

// ProfileFunc returns the name permitted by the profile scope.
type ProfileFunc func(context.Context, string) (string, error)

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
	ID, CSRF, ClientID, Subject string
	PostLogoutRedirectURI       string
	State                       string
}

// EndSession terminates the exact host session identified by sessionRef.
// Implementations must be idempotent and never revoke other sessions.
type EndSession func(ctx context.Context, sessionRef string) error

// ServiceIdentity identifies a non-interactive client_credentials grant request.
// It carries no human subject or browser session.
type ServiceIdentity struct {
	ClientID, Audience string
	Scopes             []string
}

// AllowService authorizes a machine-to-machine client_credentials request.
// Return (true, nil) to allow, (false, nil) to deny, or (false, err) on dependency failure.
type AllowService func(context.Context, ServiceIdentity) (bool, error)
