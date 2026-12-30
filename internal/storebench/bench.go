// Package storebench exercises the same transaction workloads on disposable stores.
package storebench

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/kv"
)

// Run measures wall time including contention. A benchmark fails if a write
// is lost, an operation fails, or the stored payload has the wrong size.
func Run(b *testing.B, s kv.Source) {
	for _, tenants := range []int{1, 8} {
		for _, writes := range []int{0, 10, 100} {
			b.Run(fmt.Sprintf("tenants=%d/write=%d", tenants, writes), func(b *testing.B) {
				ctx := b.Context()
				stores := make([]ax.Store, tenants)
				for i := range stores {
					stores[i] = kv.Namespace(s, fmt.Sprintf("bench-%d", i))
					if err := stores[i].Update(ctx, func(t ax.Tx) error { return t.StateTx().Set(ctx, "row", make([]byte, 512)) }); err != nil {
						b.Fatal(err)
					}
				}
				var counter atomic.Uint64
				// Fixed-size stratified sample even when Go auto-calibrates b.N.
				stride, indices := sampleIndices(b.N)
				samples := make([]int64, len(indices))
				b.ReportAllocs()
				b.ResetTimer()
				b.RunParallel(func(pb *testing.PB) {
					for pb.Next() {
						i := int(counter.Add(1) - 1)
						store := stores[(i+i/10)%tenants]
						start := time.Now()
						var err error
						if i%10 < writes/10 {
							err = store.Update(ctx, func(tx ax.Tx) error {
								v, e := tx.State().Get(ctx, "row")
								if e != nil {
									return e
								}
								if len(v) != 512 {
									return ax.ErrInvalid
								}
								binary.BigEndian.PutUint64(v, binary.BigEndian.Uint64(v)+1)
								return tx.StateTx().Set(ctx, "row", v)
							})
						} else {
							var v []byte
							v, err = ax.Get(ctx, store, "row")
							if err == nil && len(v) != 512 {
								err = ax.ErrInvalid
							}
						}
						if i == indices[i/stride] {
							samples[i/stride] = time.Since(start).Nanoseconds()
						}
						if err != nil {
							b.Error(err)
							return
						}
					}
				})
				b.StopTimer()
				var total uint64
				for _, s := range stores {
					v, err := ax.Get(ctx, s, "row")
					if err != nil || len(v) != 512 {
						b.Fatal("invalid final record", err)
					}
					total += binary.BigEndian.Uint64(v)
				}
				if want := (b.N/10)*(writes/10) + min(b.N%10, writes/10); int(total) != want {
					b.Fatalf("committed %d of %d", total, want)
				}
				slices.Sort(samples)
				for _, q := range []int{95, 99} {
					b.ReportMetric(float64(samples[(len(samples)*q-1)/100])/1e3, fmt.Sprintf("p%d-us", q))
				}
				b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "ops/s")
			})
		}
	}
}

// Randomize the sampled position within each stratum so the sample does not
// synchronize with the ten-operation read/write cycle.
func sampleIndices(n int) (int, []int) {
	stride := (n + 65535) / 65536
	indices := make([]int, (n+stride-1)/stride)
	rng := rand.New(rand.NewPCG(1, 2))
	for j := range indices {
		start := j * stride
		indices[j] = start + rng.IntN(min(stride, n-start))
	}
	return stride, indices
}
