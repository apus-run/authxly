package kv

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
)

// Each Update stages its own deletes, including attempts rolled back by
// the backend. The unknown-commit case deliberately loses a successful reply.
type cleanupBackend struct {
	Backend
	remaining  int
	limits     []int
	retry      bool
	secondErr  error
	reschedule bool
}

type cleanupTx struct {
	Tx
	backend        *cleanupBackend
	deleted, moved int
}

func (s *cleanupBackend) Update(ctx context.Context, ns string, fn func(Tx) error) error {
	if s.retry {
		s.retry = false
		if err := fn(&cleanupTx{backend: s}); err != nil {
			return err
		}
	}
	tx := &cleanupTx{backend: s}
	if err := fn(tx); err != nil {
		return err
	}
	var err error
	if len(s.limits) == 2 {
		err = s.secondErr
	}
	if err == nil || errors.Is(err, ax.ErrCommitUnknown) {
		s.remaining -= tx.deleted + tx.moved
	}
	return err
}

func (t *cleanupTx) Due(_ context.Context, _ time.Time, limit int) ([]string, error) {
	s := t.backend
	s.limits = append(s.limits, limit)
	keys := make([]string, min(limit, s.remaining))
	for i := range keys {
		keys[i] = fmt.Sprint(i)
	}
	if s.reschedule && len(s.limits) == 1 {
		keys[0] = "grant/later"
	}
	return keys, nil
}

func (t *cleanupTx) Get(context.Context, string) ([]byte, error) {
	return []byte(`{"ID":"later","RedeemBy":"2040-01-01T00:00:00Z"}`), nil
}

func (t *cleanupTx) Expire(_ context.Context, k string, at time.Time) error {
	if k != "grant/later" || at.Year() != 2040 {
		return ax.ErrInvalid
	}
	t.moved++
	return nil
}

func (t *cleanupTx) Delete(_ context.Context, k string) error {
	if k == "grant/later" {
		return ax.ErrInvalid
	}
	t.deleted++
	return nil
}

func TestSweepBudget(t *testing.T) {
	for _, limit := range []int{1, 19, 20, 21, 1000} {
		s := &cleanupBackend{remaining: 1001}
		n, err := sweep(t.Context(), s, time.Unix(1, 0), limit)
		var want []int
		for i := 0; i < limit; i += 20 {
			want = append(want, min(20, limit-i))
		}
		if err != nil || n != limit || s.remaining != 1001-limit || !slices.Equal(s.limits, want) {
			t.Fatal(limit, n, s, err)
		}
	}
}

func TestSweepCommittedCount(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		backend                   cleanupBackend
		limit, removed, remaining int
		limits                    []int
	}{
		{"short page", cleanupBackend{remaining: 23}, 100, 23, 0, []int{20, 20}},
		{"rolled back attempt", cleanupBackend{remaining: 21, retry: true}, 21, 21, 0, []int{20, 20, 1}},
		{"rescheduled", cleanupBackend{remaining: 22, reschedule: true}, 21, 20, 1, []int{20, 1}},
		{"rollback", cleanupBackend{remaining: 65, secondErr: ax.ErrConflict}, 65, 20, 45, []int{20, 20}},
		{"cancel", cleanupBackend{remaining: 65, secondErr: context.Canceled}, 65, 20, 45, []int{20, 20}},
		{"lost reply", cleanupBackend{remaining: 65, secondErr: ax.ErrCommitUnknown}, 65, 20, 25, []int{20, 20}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &tc.backend
			n, err := sweep(t.Context(), s, time.Unix(1, 0), tc.limit)
			if !errors.Is(err, s.secondErr) || n != tc.removed || s.remaining != tc.remaining || !slices.Equal(s.limits, tc.limits) {
				t.Fatalf("removed=%d remaining=%d limits=%v err=%v", n, s.remaining, s.limits, err)
			}
		})
	}
}

type singleBatchBackend struct{ cleanupBackend }

func (*singleBatchBackend) SingleExpiryBatch() bool { return true }

func TestSingleExpiryBatchThroughDecorators(t *testing.T) {
	b := &singleBatchBackend{cleanupBackend{remaining: 1000}}
	s, err := New(b)
	if err != nil {
		t.Fatal(err)
	}
	secured, err := Protect(Namespace(s, "one"), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	n, err := Namespace(secured, "two").DeleteExpired(t.Context(), time.Unix(1, 0), 1000)
	if err != nil || n != 1000 || !slices.Equal(b.limits, []int{1000}) {
		t.Fatal(n, b.limits, err)
	}
}
