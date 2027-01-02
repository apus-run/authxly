package model

import (
	"time"
)

// RetryPolicy controls per-item delays for events and logout work.
// Only events are moved to dead letters. MaxAttempts includes
// the first attempt. Zero values select 5 attempts, 1 second and 1 minute.
type RetryPolicy struct {
	MaxAttempts            int
	InitialDelay, MaxDelay time.Duration
}

// OutboxStatus counts queued events, including leased or deferred ones.
type OutboxStatus struct{ Pending, Dead uint64 }

// DeadLetter omits the consumer's error, which may contain sensitive data.
type DeadLetter struct {
	Event    Event
	Attempts int
	FailedAt time.Time
}
