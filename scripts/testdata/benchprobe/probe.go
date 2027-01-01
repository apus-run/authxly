// Package benchprobe is installed only in disposable contention builds.
// Go runs the sub-benchmarks serially. Reset after setup and report after join.
package benchprobe

import (
	"database/sql"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var (
	Limit        = -1
	enabled      = os.Getenv("AX_DIAG") != "off"
	counters     sync.Map
	keys         map[string]string
	waits        []int64
	offset       atomic.Int64
	active, peak atomic.Int64
)

func init() {
	if raw := os.Getenv("AX_SLOTS"); raw != "" {
		var err error
		Limit, err = strconv.Atoi(raw)
		if err != nil || Limit < 0 {
			panic("invalid AX_SLOTS")
		}
	}
}
func Reset(n int, heads map[string]int) {
	if pool != nil {
		before = pool.Stats()
	}
	counters.Clear()
	keys = map[string]string{}
	for prefix, i := range heads {
		keys[prefix] = []string{"subject", "client", "session"}[i]
	}
	waits = make([]int64, n)
	offset.Store(0)
	peak.Store(0)
}
func Add(name string, n int64) {
	if !enabled {
		return
	}
	v, ok := counters.Load(name)
	if !ok {
		v, _ = counters.LoadOrStore(name, new(atomic.Int64))
	}
	v.(*atomic.Int64).Add(n)
}
func Elapsed(name string, t time.Time) { Add(name+"-ns", time.Since(t).Nanoseconds()) }
func Timed(name string) func() {
	start := time.Now()
	return func() { Elapsed(name, start) }
}
func Queue(q string) string {
	if strings.HasPrefix(q, "index/client/") {
		return "client"
	}
	if q == "events" {
		return "events"
	}
	return "other"
}
func Changed(k string) {
	kind := "other"
	if strings.HasPrefix(k, "owner/") && len(k) >= 71 {
		if owner, ok := keys[k[:71]]; ok {
			kind = owner + "-link"
			if len(k) == 71 {
				kind = owner + "-head"
			}
		}
	} else if strings.Contains(k, "sp/") {
		kind = "participant"
	}
	Add("changed-"+kind, 1)
}
func Admitted(start time.Time, bypass bool) func() {
	if !enabled {
		return func() {}
	}
	if bypass {
		Add("overflow", 1)
	}
	if i := offset.Add(1) - 1; i < int64(len(waits)) {
		waits[i] = time.Since(start).Nanoseconds()
	}
	n := active.Add(1)
	for old := peak.Load(); n > old; old = peak.Load() {
		if peak.CompareAndSwap(old, n) {
			break
		}
	}
	return func() { active.Add(-1) }
}
func Report(b *testing.B) {
	for name, value := range Metrics(b) {
		b.ReportMetric(value, name)
	}
}
func Metrics(b testing.TB) map[string]float64 {
	metrics := make(map[string]float64)
	if !enabled {
		return metrics
	}
	if pool != nil {
		stats := pool.Stats()
		Add("pool-wait-ns", (stats.WaitDuration - before.WaitDuration).Nanoseconds())
		Add("pool-waits", stats.WaitCount-before.WaitCount)
		pool = nil
	}
	counters.Range(func(k, v any) bool { metrics[k.(string)] = float64(v.(*atomic.Int64).Load()); return true })
	if n := offset.Load(); n != 0 {
		if n != int64(len(waits)) || active.Load() != 0 {
			b.Fatal("admission count", n, active.Load())
		}
		slices.Sort(waits)
		metrics["admission-p99-us"] = float64(waits[(99*n-1)/100]) / 1000
		metrics["active-peak"] = float64(peak.Load())
	}
	return metrics
}

func RedisChange(v any, keys []string, base string) {
	if i, ok := v.(int64); ok && i < 0 && -i <= int64(len(keys)) {
		Changed(strings.TrimPrefix(keys[-i-1], base+"v:"))
		return
	}
	Add("changed-unidentified", 1)
}

var pool *sql.DB
var before sql.DBStats

func Pool(db *sql.DB) { pool = db }
