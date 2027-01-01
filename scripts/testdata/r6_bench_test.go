package protocol_test

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/kv"
	"github.com/apus-run/authxly/store"
)

// Compiled only by build_contention.py, in a disposable copy of each version.
func init() { instrumentContention = measureWrites }

const (
	subject = iota
	client
	session
)

type counts struct {
	writes, bytes, indexWrites, indexBytes int64
	owners                                 [3]bool
}

type meter struct {
	kv.Backend
	heads                                                map[string]int
	attempted, attemptedBytes, committed, committedBytes atomic.Int64
	indexWrites, indexBytes, commits                     atomic.Int64
	repeated                                             [3]atomic.Int64
}

type meteredTx struct {
	kv.Tx
	heads map[string]int
	counts
}

func measureWrites(b *testing.B, s ax.Store, writers []writer) (ax.Store, func(int)) {
	m := &meter{Backend: kv.BenchmarkBackend(s.(kv.Source)), heads: make(map[string]int)}
	for _, w := range writers {
		for i, id := range []string{"s" + string(w.access.Subject), "c" + string(w.access.ClientID), "r" + w.session} {
			m.heads[fmt.Sprintf("owner/%x/", sha256.Sum256([]byte(id)))] = i
		}
	}
	wrapped, err := kv.New(m)
	if err != nil {
		b.Fatal(err)
	}
	return wrapped, func(success int) {
		if m.commits.Load() != int64(success) {
			b.Fatalf("verified KV commits %d, successes %d", m.commits.Load(), success)
		}
		for i, name := range []string{"subject", "client", "session"} {
			b.ReportMetric(float64(m.repeated[i].Load()), name+"-index-retries")
		}
		b.ReportMetric(float64(m.committed.Load()), "kv-writes")
		b.ReportMetric(float64(m.committedBytes.Load()), "kv-bytes")
		b.ReportMetric(float64(m.attempted.Load()), "all-kv-writes")
		b.ReportMetric(float64(m.attemptedBytes.Load()), "all-kv-bytes")
		b.ReportMetric(float64(m.indexWrites.Load()), "index-writes")
		b.ReportMetric(float64(m.indexBytes.Load()), "index-bytes")
	}
}

// Count actual re-entry into each index, including retries that stop before
// reaching the next one. A replay is not proof of which key caused a conflict.
func (m *meter) Update(ctx context.Context, ns string, fn func(kv.Tx) error) error {
	var attempted, size int64
	var visits [3]int64
	var last counts
	err := m.Backend.Update(ctx, ns, func(tx kv.Tx) error {
		t := &meteredTx{Tx: tx, heads: m.heads}
		err := fn(t)
		last = t.counts
		attempted += last.writes
		size += last.bytes
		for i, seen := range last.owners {
			if seen {
				visits[i]++
			}
		}
		return err
	})
	for i, n := range visits {
		if n > 1 {
			m.repeated[i].Add(n - 1)
		}
	}
	m.attempted.Add(attempted)
	m.attemptedBytes.Add(size)
	if err == nil {
		m.commits.Add(1)
		if last.owners != [3]bool{true, true, true} {
			panic("successful grant skipped an owner index")
		}
		m.committed.Add(last.writes)
		m.committedBytes.Add(last.bytes)
		m.indexWrites.Add(last.indexWrites)
		m.indexBytes.Add(last.indexBytes)
	}
	return err
}

func (t *meteredTx) Get(c context.Context, k string) ([]byte, error) {
	if i, ok := t.heads[k]; ok {
		t.owners[i] = true
	}
	return t.Tx.Get(c, k)
}

// Logical KV input bytes. Timestamps use eight bytes. Backend encoding,
// journaling, replication and storage-engine write amplification are excluded.
func (t *meteredTx) write(size int, index bool) {
	t.writes++
	t.bytes += int64(size)
	if index {
		t.indexWrites++
		t.indexBytes += int64(size)
	}
}

func (t *meteredTx) Set(c context.Context, k string, v []byte) error {
	t.write(len(k)+len(v), strings.HasPrefix(k, "owner/"))
	return t.Tx.Set(c, k, v)
}
func (t *meteredTx) Expire(c context.Context, k string, at time.Time) error {
	t.write(len(k)+8, false)
	return t.Tx.Expire(c, k, at)
}
func (t *meteredTx) Push(c context.Context, j store.Job) error {
	index := strings.HasPrefix(j.Queue, "index/client/v1/")
	if index {
		t.owners[client] = true
	}
	t.write(len(j.Queue)+len(j.ID)+len(j.Item)+8, index)
	return t.Tx.Push(c, j)
}
func (t *meteredTx) Delete(c context.Context, k string) error {
	t.write(len(k), strings.HasPrefix(k, "owner/"))
	return t.Tx.Delete(c, k)
}
