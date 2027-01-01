package authxly

import (
	"context"

	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/model"
	"github.com/apus-run/authxly/store"
)

// Grant is the ledger's authoritative user authorization. Protocol snapshots
// are not a source of identity, audience or scopes.
type Grant = model.Grant

type InteractionID = model.InteractionID

// GrantQuery selects an intersection of owners. An empty selector matches
// nothing. Cursor is opaque and bound to the filter. Limit defaults to 50.
type GrantQuery = model.GrantQuery

type GrantPage = model.GrantPage

// GrantDecision requires an explicit, nonempty selection.
type GrantDecision = model.GrantDecision

const InteractionTTL = model.InteractionTTL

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
type Reader = store.Reader

// Tx reads its own writes. Creation never overwrites a record. Consumption,
// activation and revocation are one-way transitions.
type Tx = store.Tx

// Store owns transaction boundaries. View invokes its callback exactly once.
// Update is serializable. Only proven, rolled-back storage conflicts may retry.
// Never retry callback errors, cancellation, or an unknown commit. Return
// ErrCommitUnknown if the outcome cannot be confirmed. Callbacks must not
// nest transactions or perform external effects. DeleteExpired removes at most
// limit records whose retention has ended, including the exact boundary.
// Cleanup can commit in batches. On error the count includes only confirmed
// deletions from completed batches, excluding any unknown commit.
type Store = store.Store
