package fosite

import (
	ax "github.com/apus-run/authxly"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Compare single-use semantics, not the durability of the two implementations.
func oneApproval(t *testing.T, commit func(string) bool) {
	t.Helper()
	var winners atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 8 {
		wg.Go(func() {
			<-start
			if commit(random()) {
				winners.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	if winners.Load() != 1 || commit(random()) {
		t.Fatal("expected exactly one approval")
	}
}
func TestApprovalContract(t *testing.T) {
	t.Run("memory-model", func(t *testing.T) {
		var used atomic.Bool
		oneApproval(t, func(string) bool { return used.CompareAndSwap(false, true) })
	})
	t.Run("postgres", func(t *testing.T) {
		db := setup(t)
		ref, pending := random(), random()
		e := ax.Ledger{Store: pgStore(db)}.Begin(t.Context(), pending, ref, "fixture", "fixture", time.Now())
		must(e)
		oneApproval(t, func(k string) bool { return save(db, k, ref, []byte("{}"), pending) })
		var n int
		must(db.QueryRow("select count(*) from ax_grant join ax_event using(k) where ref=$1 and kind='approved'", ref).Scan(&n))
		if n != 1 {
			t.Fatal("approval event count")
		}
	})
}
