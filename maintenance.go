package authxly

import (
	"context"
	"time"

	"github.com/apus-run/authxly/internal/ledger"
)

// Maintenance operates on a quiesced partition. Archive only after the host's
// retention window and once all readers understand the archive format.
type Maintenance struct{ ledger ledger.Ledger }

func (m *Maintenance) ArchiveReceipt(ctx context.Context, id string, after time.Time) error {
	if id == "" || after.IsZero() {
		return ErrInvalid
	}
	return m.ledger.Reclaim(ctx, "receipt", id, after)
}
func (m *Maintenance) ArchiveSession(ctx context.Context, ref SessionRef, after time.Time) error {
	if ref == "" || after.IsZero() {
		return ErrInvalid
	}
	return m.ledger.Reclaim(ctx, "f", string(ref), after)
}

// RebuildParticipants schedules expiry of a legacy session's participant list.
func (m *Maintenance) RebuildParticipants(ctx context.Context, ref SessionRef) error {
	if ref == "" {
		return ErrInvalid
	}
	return m.ledger.Backfill(ctx, "sp", string(ref))
}

// RestoreLogout queues a known pending legacy session termination once.
func (m *Maintenance) RestoreLogout(ctx context.Context, ref SessionRef) error {
	if ref == "" {
		return ErrInvalid
	}
	return m.ledger.Backfill(ctx, "logout", string(ref))
}
