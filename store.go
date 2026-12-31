package authxly

import (
	"context"

	"github.com/apus-run/authxly/internal/ledger"
)

// Grant is the ledger's authoritative user authorization. Protocol snapshots
// are not a source of identity, audience or scopes.
type Grant = ledger.Grant

// Job is a detached queue entry. ID is opaque, Position is a backend-
// assigned cursor. Only a successful Claim returns a lease token.
type Job = ledger.Job

// QueueQuery pages entries in enqueue order, including deferred and leased jobs.
type QueueQuery = ledger.QueueQuery

// Claim selects ready jobs. Ordered claims inspect just the absolute head.
// Now and Lease use the worker's clock, including on acknowledgement.
type Claim = ledger.Claim

// QueueReader shares the enclosing transaction's snapshot.
type QueueReader = ledger.QueueReader

// QueueTx participates in the same commit as domain changes. Retry, dead
// lettering and requeue are atomic Ack + Enqueue operations. Release keeps
// the original position. Ack and Release reject stale or expired leases.
type QueueTx = ledger.QueueTx

// Digest is a storage identifier supplied by the protocol adapter, never a
// bearer credential. All credential kinds share the same identifier space.
type Digest = ledger.Digest

type InteractionID = ledger.InteractionID

type TokenKind = ledger.TokenKind

// Token stores the exact audience and permissions of this credential.
// Service tokens have no user grant. Only codes carry opaque protocol data.
type Token = ledger.Token

// Interaction holds exactly one browser step. A trusted decision rotates
// its identifier and preserves the deadline. Provider confirmation is in place.
type Interaction = ledger.Interaction

// ConsentState carries a proposed grant until the user selects scopes.
type ConsentState = ledger.ConsentState

// Confirmation binds one native provider callback to the approved session.
type Confirmation = ledger.Confirmation

// Activation fixes the grant lifetime once, when a code is first redeemed.
type Activation = ledger.Activation

type GrantRevocation = ledger.GrantRevocation

// GrantQuery selects an intersection of owners. An empty selector matches
// nothing. Cursor is opaque and bound to the filter. Limit defaults to 50.
type GrantQuery = ledger.GrantQuery

type GrantPage = ledger.GrantPage

// GrantDecision requires an explicit, nonempty selection.
type GrantDecision = ledger.GrantDecision

const (
	KindCode    = ledger.KindCode
	KindAccess  = ledger.KindAccess
	KindRefresh = ledger.KindRefresh
	KindService = ledger.KindService
)

const InteractionTTL = ledger.InteractionTTL

// LoginState holds a short-lived pending login or reauthentication interaction.
type LoginState = ledger.LoginState

// LogoutState holds a short-lived logout confirmation record bound to one browser and session.
type LogoutState = ledger.LogoutState

// StateReader and StateTx are the byte storage port for auxiliary state.
// Get returns an independent copy. Set copies input. Delete is idempotent.
type StateReader = ledger.StateReader

type StateTx = ledger.StateTx

// Get reads one key and discards the result if the snapshot fails.
func Get(ctx context.Context, s Store, key string) ([]byte, error) {
	return ledger.Get(ctx, s, key)
}

// UpdateOnce records a receipt in the same transaction as the consumer's
// mutation. The key must identify exactly one immutable operation in this
// namespace. The callback can run more than once, but its changes commit
// only once. It must only modify the supplied Tx, never an external service.
func UpdateOnce(c context.Context, s Store, id string, fn func(Tx) error) error {
	return ledger.UpdateOnce(c, s, id, fn)
}

// Reader is a consistent snapshot. Missing records return ErrNotFound.
// Results are detached from the store. Do not retain a reader after its callback.
type Reader = ledger.Reader

// Tx reads its own writes. Creation never overwrites a record. Consumption,
// activation and revocation are one-way transitions.
type Tx = ledger.Tx

// Store owns transaction boundaries. View invokes its callback exactly once.
// Update is serializable. Only proven, rolled-back storage conflicts may retry.
// Never retry callback errors, cancellation, or an unknown commit. Return
// ErrCommitUnknown if the outcome cannot be confirmed. Callbacks must not
// nest transactions or perform external effects. DeleteExpired removes at most
// limit records whose retention has ended, including the exact boundary.
type Store = ledger.Store

type Continuation = ledger.Continuation
