package protocol_test

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
)

// Keep expiration deterministic even on the slowest backend. Wall time controls
// foreground latency and the maintenance schedule, never the fixture lifetime.
func BenchmarkLifecycle(b *testing.B) {
	protocolStores(b, func(b *testing.B, db string) {
		if b.N < runtime.GOMAXPROCS(0) {
			return
		}
		c := b.Context()
		now := time.Now()
		l := processLedger(backend(b, db), "", now)
		writers := prepareWriters(b, l, "exchange", "B1")
		initial := int(queueSize(b, l))
		const expired, retiring = 40, 20
		if err := l.Store.Update(c, func(t ax.Tx) error {
			for i := range expired + retiring {
				until, subject := now.Add(-time.Minute), ax.SubjectID("expired")
				if i >= expired {
					until, subject = now.Add(time.Hour), "retiring"
				}
				if err := t.CreateGrant(c, ax.Grant{ID: ax.GrantID("old" + strconv.Itoa(i)), Subject: subject, SessionRef: ax.SessionRef(subject), ClientID: "0", GrantType: ax.GrantTypeAuthorizationCode, Issuer: l.Issuer, Audience: "api", Scopes: []string{"read"}, CreatedAt: now.Add(-time.Hour), RedeemBy: until}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			b.Fatal(err)
		}
		var mu sync.Mutex
		seen := map[string]ax.Event{}
		var repeated, conflicts int
		l.Now = func() time.Time { return now }
		receipts := map[string]bool{}
		worker, err := l.Worker(ax.WorkerConfig{Observer: func(context.Context, ax.Observation) {}, BatchSize: 20, Concurrency: 8, Deliver: func(_ context.Context, e ax.Event) error {
			mu.Lock()
			defer mu.Unlock()
			if old, ok := seen[e.ID]; ok {
				if old != e {
					return fmt.Errorf("event changed on redelivery")
				}
				repeated++
				return nil
			}
			if e.ID == "" || e.Issuer != l.Issuer {
				return fmt.Errorf("duplicate or invalid event")
			}
			seen[e.ID] = e
			if e.Kind == ax.EventTokenExchanged {
				if receipts[e.Reference] {
					return fmt.Errorf("duplicate exchange")
				}
				receipts[e.Reference] = true
			}
			return nil
		}})
		if err != nil {
			b.Fatal(err)
		}
		q := ax.GrantQuery{Subject: "retiring", Limit: 5}
		var revoked, removed, acked, rounds int
		step := func() error {
			if revoked < retiring {
				page, err := l.RevokeGrants(c, q, "retire")
				if err != nil {
					return err
				}
				revoked += page.Revoked
				q.Cursor = page.Next
				if page.Next == "" && revoked != retiring {
					return fmt.Errorf("short revocation page %d", revoked)
				}
			}
			report, err := worker.RunOnce(c)
			removed += report.Removed
			acked += report.Events
			rounds++
			return err
		}
		start, done := make(chan struct{}), make(chan struct{})
		bg := make(chan error, 1)
		go func() {
			<-start
			ticker := time.NewTicker(100 * time.Millisecond)
			defer ticker.Stop()
			for {
				if err := step(); err != nil {
					if !onlyConflicts(err) {
						bg <- err
						return
					}
					conflicts++
				}
				select {
				case <-ticker.C:
				case <-done:
					bg <- nil
					return
				}
			}
		}()
		issued := make([]bool, b.N)
		var wg sync.WaitGroup
		for slot, w := range writers {
			wg.Go(func() {
				<-start
				for i := slot; i < b.N; i += len(writers) {
					ok, err := w.issue(c, l, "exchange", "g"+strconv.Itoa(i))
					if err != nil || !ok {
						b.Errorf("issue %d: %v", i, err)
						return
					}
					issued[i] = true
				}
			})
		}
		b.ResetTimer()
		close(start)
		wg.Wait()
		close(done)
		b.StopTimer()
		if err := <-bg; err != nil {
			b.Fatal("background", err)
		}
		b.ReportMetric(float64(rounds), "concurrent-batches")
		// A lost Ack leaves the original 30s lease intact. Let it expire
		// before the next scheduled pass, without expiring the 60s grants.
		now = now.Add(31 * time.Second)
		drain := time.Now()
		want := initial + b.N + retiring
		for i := 0; i < want+10; i++ {
			if err := step(); err != nil {
				b.Fatal("drain", err)
			}
			if acked == want && removed >= expired && revoked == retiring {
				break
			}
		}
		b.ReportMetric(time.Since(drain).Seconds(), "drain-s")
		if acked != want || len(seen) != want || len(receipts) != b.N || queueSize(b, l) != 0 || removed != expired || revoked != retiring {
			b.Fatalf("ack=%d/%d unique=%d receipts=%d removed=%d revoked=%d", acked, want, len(seen), len(receipts), removed, revoked)
		}
		b.ReportMetric(float64(repeated), "redelivered")
		b.ReportMetric(float64(conflicts), "background-conflicts")
		b.ReportMetric(float64(acked), "ack")
		b.ReportMetric(float64(revoked), "revoked")
		b.ReportMetric(float64(removed), "removed")
		expected := map[ax.GrantID]bool{}
		for i := range writers {
			expected[ax.GrantID("src"+strconv.Itoa(i))] = true
		}
		for i, ok := range issued {
			id := "g" + strconv.Itoa(i)
			if !ok || !receipts["at"+id] {
				b.Fatal("missing receipt", i)
			}
			verifyExchange(b, l, id, ok, writers[i%len(writers)])
			expected[ax.GrantID(id)] = true
		}
		if err := l.Store.View(c, func(r ax.Reader) error {
			for i := range expired + retiring {
				id := ax.GrantID("old" + strconv.Itoa(i))
				g, err := r.Grant(c, id)
				if i < expired && errors.Is(err, ax.ErrNotFound) {
					continue
				}
				if i < expired || err != nil || g.RevokedAt.IsZero() {
					return fmt.Errorf("old grant %d: %v", i, err)
				}
				expected[id] = true
			}
			return nil
		}); err != nil {
			b.Fatal(err)
		}
		checkGrantList(b, l, ax.GrantQuery{ClientID: "0", Limit: 100}, expected)
		checkGrantList(b, l, ax.GrantQuery{Subject: "expired", Limit: 100}, nil)
		checkGrantList(b, l, ax.GrantQuery{SessionRef: "expired", Limit: 100}, nil)
	})
}

func checkGrantList(b testing.TB, l ledger.Ledger, q ax.GrantQuery, want map[ax.GrantID]bool) {
	c := b.Context()
	for {
		var page ax.GrantPage
		if err := l.Store.View(c, func(r ax.Reader) error {
			var err error
			page, err = r.Grants(c, q)
			return err
		}); err != nil {
			b.Fatal(err)
		}
		for _, g := range page.Grants {
			if !want[g.ID] {
				b.Fatal("unexpected index entry", g.ID)
			}
			delete(want, g.ID)
		}
		if page.Next == "" {
			break
		}
		if page.Next == q.Cursor {
			b.Fatal("stalled cursor")
		}
		q.Cursor = page.Next
	}
	if len(want) != 0 {
		b.Fatal("missing index entries", len(want))
	}
}

// RunOnce joins failures from independent queues. Never classify a joined
// failure as replayable if even one cause is uncertain.
func onlyConflicts(err error) bool {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		for _, cause := range joined.Unwrap() {
			if !onlyConflicts(cause) {
				return false
			}
		}
		return len(joined.Unwrap()) > 0
	}
	if cause := errors.Unwrap(err); cause != nil {
		return onlyConflicts(cause)
	}
	return err == ax.ErrConflict
}
