package model

import (
	"context"
	"time"
)

// WorkerConfig enables each delivery queue by supplying its callback.
// Cleanup always runs. Callbacks must be idempotent and honor cancellation.
// Run may invoke callbacks for different queues concurrently.
type WorkerConfig struct {
	Observer     func(context.Context, Observation)
	Interval     time.Duration // idle interval and base delay, default one minute
	MaxBackoff   time.Duration // caps every failure delay, default five minutes
	BatchSize    int           // per queue, default 100, maximum 1000
	EndSession   EndSession
	NotifyLogout NotifyLogout
	Deliver      Deliver
	Retry        RetryPolicy
	// OnError receives serialized failure notifications from Run.
	OnError func(error)
	// StopOnError restores the former exit behavior for unhandled failures.
	// OnError and successfully recorded outbox retries still allow Run to continue.
	StopOnError bool
	// Concurrency caps simultaneous callbacks per delivery queue in Run
	// and RunOnce. Zero and one are serial. Values above 32 are invalid.
	// Multiple callbacks may complete out of order. Cleanup stays serial.
	Concurrency int
}

type WorkReport struct {
	Sessions      int
	Notifications LogoutDeliveryReport
	Events        int
	Retried, Dead int
	Removed       int
	// Backlog means at least one queue completed a full batch of attempts.
	// Deferred entries scanned without a delivery do not count.
	Backlog bool
}
