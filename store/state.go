package store

import (
	"context"
	"time"
)

// StateReader and StateTx are the byte storage port for auxiliary state.
// Get returns an independent copy. Set copies input. Delete is idempotent.
type StateReader interface {
	Get(context.Context, string) ([]byte, error)
}

type StateTx interface {
	StateReader
	Set(context.Context, string, []byte) error
	Delete(context.Context, string) error
	// Expire schedules an existing key independently of its bytes. Missing keys are ignored. Set preserves the deadline,
	// another Expire replaces it, and Delete clears it.
	Expire(context.Context, string, time.Time) error
}
