package model

import (
	"time"
)

// Observation uses bounded labels only. It never contains request paths,
// client or subject IDs, storage keys, event payloads, or error strings.
type Observation struct {
	Operation string
	Endpoint  Endpoint
	Outcome   string
	Status    int
	Count     int
	Attempts  int // Update callbacks, including the initial attempt.
	Duration  time.Duration
}
