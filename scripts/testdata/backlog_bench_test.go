package protocol_test

import (
	"fmt"
	"runtime"
	"runtime/metrics"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	probe "github.com/apus-run/authxly/internal/benchprobe"
	"github.com/apus-run/authxly/storage/kv"
	"github.com/apus-run/authxly/storage/memory"
	"github.com/apus-run/authxly/store"
)

// One native queue at a time. Only appends are parallel. The other phases
// traverse the same committed positions serially to keep the workload fixed.
func BenchmarkBacklog(b *testing.B) {
	for _, kind := range []string{"events", "client"} {
		for _, depth := range []int{100, 1000, 10000, 100000} {
			b.Run(fmt.Sprintf("%s/%d", kind, depth), func(b *testing.B) {
				if b.N < 2 {
					return
				}
				measureQueue(b, kind, depth)
			})
		}
	}
}

func gcSeconds() float64 {
	s := []metrics.Sample{{Name: "/cpu/classes/gc/total:cpu-seconds"}}
	metrics.Read(s)
	return s[0].Value.Float64()
}

func liveHeap() uint64 {
	s := []metrics.Sample{{Name: "/gc/heap/live:bytes"}}
	metrics.Read(s)
	return s[0].Value.Uint64()
}

func measureQueue(b *testing.B, kind string, depth int) {
	raw := kv.BenchmarkBackend(memory.New())
	c := b.Context()
	name, item := kind, make([]byte, 192)
	if name == "client" {
		name = "index/client/v1/" + strings.Repeat("a", 64)
		item = make([]byte, 16)
	}
	job := func(i int) store.Job { return store.Job{Queue: name, ID: strconv.Itoa(i), Item: item} }
	if err := raw.Update(c, "", func(t kv.Tx) error {
		for i := range depth {
			if err := t.Push(c, job(i)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		b.Fatal(err)
	}
	var next atomic.Int64
	var peak atomic.Uint64
	probe.Reset(b.N, nil)
	runtime.GC()
	peak.Store(liveHeap())
	gc := gcSeconds()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			i := int(next.Add(1)) - 1
			if err := raw.Update(c, "", func(t kv.Tx) error { return t.Push(c, job(depth+i)) }); err != nil {
				b.Error(err)
				return
			}
			if i%128 == 0 {
				n := liveHeap()
				for prev := peak.Load(); n > prev; prev = peak.Load() {
					if peak.CompareAndSwap(prev, n) {
						break
					}
				}
			}
		}
	})
	b.StopTimer()
	b.ReportMetric(gcSeconds()-gc, "gc-cpu-s")
	b.ReportMetric(float64(peak.Load()), "sampled-live-B")
	probe.Report(b)
	total := depth + b.N
	query := func(after, limit int) kv.Filter {
		return kv.Filter{QueueQuery: store.QueueQuery{Queue: name, After: uint64(after), Limit: limit}}
	}
	ids := make([]string, b.N)
	start := time.Now()
	for i := range b.N {
		if err := raw.View(c, "", func(r kv.Reader) error {
			offset := (i * 127) % (total - 32)
			rows, err := r.Select(c, query(offset, 32))
			if err != nil {
				return err
			}
			if len(rows) != 32 || rows[0].Position != uint64(offset+1) || rows[31].Position != uint64(offset+32) {
				return fmt.Errorf("range at %d", offset)
			}
			return nil
		}); err != nil {
			b.Fatal(err)
		}
	}
	report := func(label string, n int) {
		b.ReportMetric(float64(time.Since(start).Nanoseconds())/float64(n), label+"-ns")
	}
	report("range", b.N)
	if err := raw.View(c, "", func(r kv.Reader) error {
		rows, err := r.Select(c, query(depth, b.N))
		if err != nil {
			return err
		}
		if len(rows) != b.N {
			return fmt.Errorf("found %d appends", len(rows))
		}
		seen := make([]bool, b.N)
		for i, j := range rows {
			val, err := strconv.Atoi(j.ID)
			if err != nil || val < depth || val >= total || seen[val-depth] || j.Position != uint64(depth+i+1) {
				return fmt.Errorf("invalid job at %d", i)
			}
			seen[val-depth] = true
			ids[i] = j.ID
		}
		return nil
	}); err != nil {
		b.Fatal(err)
	}
	until := time.Now().Add(time.Hour)
	start = time.Now()
	for _, id := range ids {
		if err := raw.Update(c, "", func(t kv.Tx) error { return t.Lease(c, name, id, "lease", until) }); err != nil {
			b.Fatal(err)
		}
	}
	report("lease", b.N)
	start = time.Now()
	for _, id := range ids {
		if err := raw.Update(c, "", func(t kv.Tx) error { return t.Remove(c, name, id) }); err != nil {
			b.Fatal(err)
		}
	}
	report("remove", b.N)
	start = time.Now()
	for i := 0; i < depth; i += 100 {
		if err := raw.Update(c, "", func(t kv.Tx) error {
			for j := i; j < min(depth, i+100); j++ {
				if err := t.Remove(c, name, strconv.Itoa(j)); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			b.Fatal(err)
		}
	}
	report("cleanup-item", depth)
	if err := raw.View(c, "", func(r kv.Reader) error {
		n, err := r.Count(c, name)
		if err == nil && n != 0 {
			return fmt.Errorf("retained %d jobs", n)
		}
		return err
	}); err != nil {
		b.Fatal(err)
	}
	runtime.GC()
	b.ReportMetric(float64(liveHeap()), "retained-process-B")
	runtime.KeepAlive(raw)
}
