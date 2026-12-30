package authxly

import (
	"context"
	"time"
)

// Job is a detached queue entry. ID is opaque, Position is a backend-
// assigned cursor. Only a successful Claim returns a lease token.
type Job struct {
	Queue, ID        string
	Position         uint64
	Item             []byte
	NotBefore, Until time.Time
	Lease            string
}

// QueueQuery pages entries in enqueue order, including deferred and leased jobs.
type QueueQuery struct {
	Queue string
	After uint64
	Limit int
}

// Claim selects ready jobs. Ordered claims inspect just the absolute head.
// Now and Lease use the worker's clock, including on acknowledgement.
type Claim struct {
	Queue   string
	Now     time.Time
	Lease   time.Duration
	Limit   int
	Ordered bool
}

// QueueReader shares the enclosing transaction's snapshot.
type QueueReader interface {
	Jobs(context.Context, QueueQuery) ([]Job, error)
	QueueSize(context.Context, string) (uint64, error)
}

// QueueTx participates in the same commit as domain changes. Retry, dead
// lettering and requeue are atomic Ack + Enqueue operations. Release keeps
// the original position. Ack and Release reject stale or expired leases.
type QueueTx interface {
	Enqueue(ctx context.Context, queue string, notBefore time.Time, item []byte) error
	Claim(context.Context, Claim) ([]Job, error)
	Ack(context.Context, Job, time.Time) error
	Release(context.Context, Job, time.Time) error
}
