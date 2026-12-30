package kv

import (
	"context"
	"math/rand/v2"
	"time"

	ax "github.com/apus-run/authxly"
)

// Retry runs up to 16 attempts. Return true only for a proven rollback
// caused by backend contention. Application errors always take precedence.
func Retry(ctx context.Context, attempt func() (retry bool, err error)) error {
	for n := range 16 {
		if err := ctx.Err(); err != nil {
			return err
		}
		retry, err := attempt()
		if err != nil || !retry {
			return err
		}
		if n == 15 {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(rand.N(100 * time.Microsecond << min(n, 7))):
		}
	}
	return ax.ErrConflict
}
