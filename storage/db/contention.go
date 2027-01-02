package db

import "context"

// The database always validates the read set. This per-Store reservation
// is solely a contention optimization for repeated single-key updates.
// Normally it covers just publication. After a conflict reserve that one
// key before taking a fresh snapshot, so a fast local writer cannot keep
// invalidating the slower writer. Never wait while holding a DB connection.
type publication struct{ hot *recordKey }

type recordKey struct{ namespace, key string }

func (s *Store) reserve(ctx context.Context, k recordKey) (func(), error) {
	done := make(chan struct{})
	for {
		owner, loaded := s.publishing.LoadOrStore(k, done)
		if !loaded {
			return func() {
				s.publishing.Delete(k)
				close(done)
			}, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-owner.(chan struct{}):
		}
	}
}
