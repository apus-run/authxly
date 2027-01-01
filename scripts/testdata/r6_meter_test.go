package protocol_test

import (
	"context"
	"errors"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/kv"
	"github.com/apus-run/authxly/store"
)

type replayBackend struct {
	kv.Backend
	result error
}

func (s replayBackend) Update(c context.Context, ns string, f func(kv.Tx) error) error {
	for range 3 {
		if err := f(probeTx{}); err != nil {
			return err
		}
	}
	return s.result
}

type probeTx struct{ kv.Tx }

func (probeTx) Get(context.Context, string) ([]byte, error)     { return nil, ax.ErrNotFound }
func (probeTx) Set(context.Context, string, []byte) error       { return nil }
func (probeTx) Expire(context.Context, string, time.Time) error { return nil }
func (probeTx) Push(context.Context, store.Job) error           { return nil }

func TestWriteMeter(t *testing.T) {
	for _, result := range []error{nil, ax.ErrConflict, ax.ErrCommitUnknown} {
		m := meter{Backend: replayBackend{result: result}, heads: map[string]int{"owner/s/": subject, "owner/r/": session}}
		c := t.Context()
		tries := 0
		err := m.Update(c, "", func(tx kv.Tx) error {
			tries++
			// Reading the same head twice is still a single index visit.
			for range 2 {
				_, _ = tx.Get(c, "owner/s/")
			}
			if err := tx.Set(c, "owner/s/", []byte("id")); err != nil {
				return err
			}
			if tries == 1 {
				return nil
			}
			if err := tx.Push(c, store.Job{Queue: "index/client/v1/x", ID: "i", Item: []byte("id")}); err != nil {
				return err
			}
			if tries == 2 {
				return nil
			}
			_, _ = tx.Get(c, "owner/r/")
			return tx.Expire(c, "grant/id", time.Now())
		})
		if !errors.Is(err, result) || m.repeated[subject].Load() != 2 || m.repeated[client].Load() != 1 || m.repeated[session].Load() != 0 {
			t.Fatal("retry accounting", err)
		}
		// Each Set is 10 bytes, each Push 28, the expiry 16.
		if m.attempted.Load() != 6 || m.attemptedBytes.Load() != 102 {
			t.Fatal("attempts", m.attempted.Load(), m.attemptedBytes.Load())
		}
		var commits int64
		if result == nil {
			commits = 1
		}
		if m.commits.Load() != commits || m.committed.Load() != 3*commits || m.committedBytes.Load() != 54*commits || m.indexWrites.Load() != 2*commits || m.indexBytes.Load() != 38*commits {
			t.Fatal("commit accounting", result)
		}
	}
}
