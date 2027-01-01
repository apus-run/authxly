package store

import (
	"context"
	"time"

	"github.com/apus-run/authxly/model"
)

// Reader is a consistent snapshot. Missing records return ErrNotFound.
// Results are detached from the store. Do not retain a reader after its callback.
type Reader interface {
	QueueReader
	Grant(context.Context, model.GrantID) (model.Grant, error)
	GrantByFamily(context.Context, model.FamilyID) (model.Grant, error)
	Token(context.Context, model.Digest) (model.Token, error)
	Interaction(context.Context, model.InteractionID) (model.Interaction, error)
	Grants(context.Context, model.GrantQuery) (model.GrantPage, error)
	// State holds auxiliary records such as the local directory and receipts.
	State() StateReader
}

// Tx reads its own writes. Creation never overwrites a record. Consumption,
// activation and revocation are one-way transitions.
type Tx interface {
	QueueTx
	Reader
	CreateGrant(context.Context, model.Grant) error
	ActivateGrant(context.Context, model.Activation) error
	RevokeGrant(context.Context, model.GrantRevocation) error
	CreateToken(context.Context, model.Token) error
	ConsumeToken(context.Context, model.Digest, time.Time) error
	RevokeToken(context.Context, model.Digest, time.Time) error
	PutInteraction(context.Context, model.Interaction) error
	DeleteInteraction(context.Context, model.InteractionID) error
	// AppendEvent must be readable by Worker. Implement it using authxly.AppendEvent.
	AppendEvent(context.Context, model.Event) error
	StateTx() StateTx
}

// Store owns transaction boundaries. View invokes its callback exactly once.
// Update is serializable. Only proven, rolled-back storage conflicts may retry.
// Never retry callback errors, cancellation, or an unknown commit. Return
// ErrCommitUnknown if the outcome cannot be confirmed. Callbacks must not
// nest transactions or perform external effects. DeleteExpired removes at most
// limit records whose retention has ended, including the exact boundary.
// Cleanup can commit in batches. On error the count includes only confirmed
// deletions from completed batches, excluding any unknown commit.
type Store interface {
	View(context.Context, func(Reader) error) error
	Update(context.Context, func(Tx) error) error
	DeleteExpired(ctx context.Context, before time.Time, limit int) (int, error)
}
