package authxly

import (
	"context"

	"github.com/apus-run/authxly/internal/ledger"
)

// Outbox controls ordered delivery, recording and quarantined events.
type Outbox struct{ ledger ledger.Ledger }

// DeliverOrdered stops on the first failed or unavailable head event.
func (a *Outbox) DeliverOrdered(ctx context.Context, limit int, deliver Deliver) (int, error) {
	return a.ledger.DeliverEvents(ctx, limit, deliver)
}

// SetEventRecording controls new outbox entries for this entire store
// partition. Existing events and required logout work are unaffected.
func (a *Outbox) SetEventRecording(ctx context.Context, enabled bool) error {
	return a.ledger.SetEventRecording(ctx, enabled)
}

// Status reads both queue sizes from one snapshot.
func (a *Outbox) Status(ctx context.Context) (OutboxStatus, error) {
	return a.ledger.Outbox(ctx)
}

// DeadLetter returns the first quarantined event or ErrNotFound.
func (a *Outbox) DeadLetter(ctx context.Context) (DeadLetter, error) {
	return a.ledger.DeadLetter(ctx)
}

// Requeue moves the expected dead-letter head to the live tail atomically.
// The event ID is unchanged and its retry budget starts over.
func (a *Outbox) Requeue(ctx context.Context, id string) error {
	return a.ledger.Requeue(ctx, id)
}

// Discard permanently removes the expected dead-letter head. A successful
// commit emits outbox.discard to the store observer or the default logger.
func (a *Outbox) Discard(ctx context.Context, id string) error {
	return a.ledger.Discard(ctx, id)
}
