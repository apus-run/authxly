package protocol_test

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	galadb "github.com/apus-run/gala/components/db"
	galaredis "github.com/apus-run/gala/components/rdb"
	"github.com/redis/go-redis/v9"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/model"
	dbstore "github.com/apus-run/authxly/storage/db"
	"github.com/apus-run/authxly/storage/memory"
	redisstore "github.com/apus-run/authxly/storage/rdb"
)

// Count callback attempts separately from writes that never entered a callback.
type counted struct {
	ax.Store
	calls, attempts, missed atomic.Uint64
}

func (s *counted) Update(c context.Context, fn func(ax.Tx) error) error {
	s.calls.Add(1)
	entered := false
	err := s.Store.Update(c, func(t ax.Tx) error {
		entered = true
		s.attempts.Add(1)
		return fn(t)
	})
	if !entered {
		s.missed.Add(1)
	}
	return err
}

func backend(b testing.TB, name string) ax.Store {
	id := "bench_" + strings.ToLower(rand.Text())
	var dialect gorm.Dialector
	switch name {
	case "memory":
		return memory.New()
	case "sqlite":
		dialect = sqlite.Open(filepath.Join(b.TempDir(), "store.db") + "?_journal_mode=WAL&_busy_timeout=5000")
	case "mysql":
		dialect = mysql.Open(os.Getenv("AUTHXLY_MYSQL_DSN"))
	case "postgres":
		dialect = postgres.Open("sslmode=disable")
	case "redis", "redis-cluster":
		var p galaredis.Provider
		var err error
		if name == "redis-cluster" {
			cli := redis.NewClusterClient(&redis.ClusterOptions{Addrs: strings.Split(os.Getenv("AUTHXLY_REDIS_CLUSTER"), ","), MaxRedirects: -1})
			p, err = galaredis.NewFromUniversalClient(cli)
			if err != nil {
				_ = cli.Close()
			}
		} else {
			p, err = galaredis.New(&galaredis.Options{Addr: os.Getenv("AUTHXLY_REDIS")})
		}
		if err != nil {
			b.Fatal(err)
		}
		b.Cleanup(func() { _ = p.Close() })
		s, err := redisstore.New(p, redisstore.WithPrefix(id))
		if err != nil {
			b.Fatal(err)
		}
		return s
	default:
		b.Fatal(name)
	}
	p, err := galadb.NewDB(dialect, &gorm.Config{Logger: logger.Discard})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = p.Close() })
	s, err := dbstore.New(p, dbstore.WithTable(id))
	if err != nil {
		b.Fatal(err)
	}
	if err := s.Migrate(b.Context()); err != nil {
		b.Fatal(err)
	}
	return s
}

func BenchmarkProtocol(b *testing.B) {
	protocolStores(b, flow)
}

func protocolStores(b *testing.B, run func(*testing.B, string)) {
	if os.Getenv("AX_TEST") == "temporary" {
		b.Run("postgres", func(b *testing.B) { run(b, "postgres") })
		return
	}
	for _, name := range []string{"memory", "sqlite", "mysql", "redis", "redis-cluster"} {
		if name == "mysql" && os.Getenv("AUTHXLY_MYSQL_DSN") == "" || name == "redis" && os.Getenv("AUTHXLY_REDIS") == "" || name == "redis-cluster" && os.Getenv("AUTHXLY_REDIS_CLUSTER") == "" {
			continue
		}
		b.Run(name, func(b *testing.B) { run(b, name) })
	}
}

func flow(b *testing.B, name string) {
	c := b.Context()
	s := &counted{Store: backend(b, name)}
	l := ledger.Ledger{Store: s, Issuer: "https://op.example"}
	const callback = "https://app.example/cb"
	for i := 0; i < b.N; i++ {
		_, err := l.SaveClient(c, ax.Client{ID: ax.ClientID(strconv.Itoa(i)), Enabled: true, GrantTypes: []ax.GrantType{ax.GrantTypeAuthorizationCode, ax.GrantTypeRefreshToken}, RedirectURIs: []string{callback}, Scopes: []string{"read"}, Audiences: []string{"api"}})
		if err != nil {
			b.Fatal(err)
		}
	}
	var next atomic.Int64
	samples := make([][4]int64, b.N)
	s.calls.Store(0)
	s.attempts.Store(0)
	s.missed.Store(0)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			i := next.Add(1) - 1
			id := strconv.FormatInt(i, 10)
			a := ax.Access{Subject: ax.SubjectID(id), ClientID: ax.ClientID(id), Audience: "api", Scopes: []string{"read"}}
			start := time.Now()
			ok, err := l.ApproveSilent(c, "code"+id, id, nil, a, callback)
			if err != nil || !ok {
				b.Error("approve", err)
				return
			}
			approved := time.Now()
			ok, err = l.PublishWithRefresh(c, ledger.RefreshIssue{GrantID: ax.GrantID("code" + id), SessionRef: ax.SessionRef(id), FamilyID: ax.FamilyID(id), AccessHash: "at" + id, RefreshHash: "rt" + id, TTL: time.Hour})
			if err != nil || !ok {
				b.Error("redeem", err)
				return
			}
			redeemed := time.Now()
			_, ok, err = l.RotateRefresh(c, ledger.Rotation{RefreshHash: "rt" + id, NextRefreshHash: "next" + id, AccessHash: "fresh" + id, ClientID: ax.ClientID(id), TTL: time.Hour})
			if err != nil || !ok {
				b.Error("rotate", err)
				return
			}
			rotated := time.Now()
			v, err := l.InspectAccessToken(c, "fresh"+id)
			if err != nil || string(v.Subject) != id {
				b.Error("inspect", err)
				return
			}
			samples[i] = [4]int64{int64(approved.Sub(start)), int64(redeemed.Sub(approved)), int64(rotated.Sub(redeemed)), int64(time.Since(rotated))}
		}
	})
	b.StopTimer()
	if b.Failed() {
		return
	}
	admin, err := ax.NewAdmin(l.Issuer, s)
	if err != nil {
		b.Fatal(err)
	}
	q, err := admin.Outbox().Status(c)
	if err != nil || q.Pending != uint64(4*b.N) {
		b.Fatalf("outbox %+v: %v, want %d", q, err, 4*b.N)
	}
	for i, stage := range []string{"approve", "redeem", "refresh", "inspect"} {
		values := make([]int64, b.N)
		for j := range values {
			values[j] = samples[j][i]
		}
		slices.Sort(values)
		b.ReportMetric(float64(values[(99*b.N-1)/100])/1000, fmt.Sprintf("%s-p99-us", stage))
	}
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "flows/s")
	s.report(b)
}

func (s *counted) report(b *testing.B) {
	calls, missed := s.calls.Load(), s.missed.Load()
	retries := s.attempts.Load() - (calls - missed)
	b.ReportMetric(float64(missed), "no-callback")
	b.ReportMetric(float64(retries), "retries")
	b.ReportMetric(100*float64(retries)/float64(calls), "retries/100writes")
}

// BenchmarkContention keeps owner identities independent across concurrent
// writers unless the scenario explicitly shares them. Each operation gets
// its own grant and credential. Setup and persisted-state checks are untimed.
func BenchmarkContention(b *testing.B) {
	protocolStores(b, func(b *testing.B, name string) {
		for _, op := range []string{"approve", "exchange"} {
			for _, load := range []string{"B0", "B1", "B2", "B3", "B4", "B4-shared-client"} {
				if op == "approve" && strings.HasPrefix(load, "B4") {
					continue
				}
				b.Run(op+"/"+load, func(b *testing.B) { contention(b, name, op, load) })
			}
		}
	})
}

const contentionRedirect = "https://app.example/cb"

type writer struct {
	access          ax.Access
	session, parent string
}

func prepareWriters(b *testing.B, l ledger.Ledger, op, load string) []writer {
	c := b.Context()
	writers := make([]writer, min(b.N, runtime.GOMAXPROCS(0)))
	for i := range writers {
		id := strconv.Itoa(i)
		w := writer{
			access:  ax.Access{Subject: ax.SubjectID(id), ClientID: ax.ClientID(id), Audience: "api", Scopes: []string{"read"}},
			session: id, parent: "parent" + id,
		}
		if load == "B1" || load == "B4-shared-client" {
			w.access.ClientID = "0"
		}
		if load == "B2" || load == "B3" || strings.HasPrefix(load, "B4") {
			w.access.Subject = "0"
		}
		if load == "B3" || strings.HasPrefix(load, "B4") {
			w.session = "0"
		}
		if strings.HasPrefix(load, "B4") {
			w.parent = "parent0"
		}
		if w.access.ClientID == ax.ClientID(id) {
			_, err := l.SaveClient(c, ax.Client{
				ID: w.access.ClientID, Enabled: true,
				GrantTypes:   []ax.GrantType{ax.GrantTypeAuthorizationCode, ax.GrantTypeTokenExchange},
				RedirectURIs: []string{contentionRedirect}, Scopes: w.access.Scopes, Audiences: []string{"api"},
			})
			if err != nil {
				b.Fatal(err)
			}
		}
		if op == "exchange" && w.parent == "parent"+id {
			ok, err := l.ApproveSilent(c, "src"+id, w.session, nil, w.access, contentionRedirect)
			if err != nil || !ok {
				b.Fatal("seed approve", err)
			}
			if ok, err = l.Publish(c, "src"+id, w.session, w.parent); err != nil || !ok {
				b.Fatal("seed publish", err)
			}
		}
		writers[i] = w
	}
	return writers
}

func (w writer) issue(c context.Context, l ledger.Ledger, op, id string) (bool, error) {
	if op == "approve" {
		return l.ApproveSilent(c, id, w.session, nil, w.access, contentionRedirect)
	}
	r, err := l.PublishExchange(c, ledger.ExchangeIssue{
		GrantID: ax.GrantID(id), AccessHash: "at" + id, SubjectTokenHash: w.parent, SessionRef: ax.SessionRef(w.session),
		ClientID: w.access.ClientID, Subject: w.access.Subject, Audience: w.access.Audience, Scopes: w.access.Scopes, TTL: time.Minute,
	})
	return r.Issued, err
}

// The instrumented build installs the same KV meter on both source trees.
// Ordinary protocol benchmarks run without the probe or any public API change.
var instrumentContention func(*testing.B, ax.Store, []writer) (ax.Store, func(int))

func contention(b *testing.B, name, op, load string) {
	c := b.Context()
	s := &counted{Store: backend(b, name)}
	l := ledger.Ledger{Store: s.Store, Issuer: "https://op.example"}
	// A slow contention run can exceed a parent token's 599-second TTL.
	// Keep the protocol clock fixed for exchange only. Measure latency
	// and storage backoff using the real clock.
	if op == "exchange" {
		now := time.Now()
		l.Now = func() time.Time { return now }
	}
	writers := prepareWriters(b, l, op, load)
	admin, err := ax.NewAdmin(l.Issuer, l.Store)
	if err != nil {
		b.Fatal(err)
	}
	before, err := admin.Outbox().Status(c)
	if err != nil {
		b.Fatal(err)
	}
	var reportWrites func(int)
	if instrumentContention != nil {
		s.Store, reportWrites = instrumentContention(b, s.Store, writers)
	}
	l.Store = s
	latency := make([]time.Duration, b.N)
	committed := make([]bool, b.N)
	var conflicts, other atomic.Int64
	var first sync.Once
	start := make(chan struct{})
	var wg sync.WaitGroup
	for slot, w := range writers {
		wg.Go(func() {
			<-start
			for i := slot; i < b.N; i += len(writers) {
				id := "g" + strconv.Itoa(i)
				at := time.Now()
				ok, err := w.issue(c, l, op, id)
				latency[i] = time.Since(at)
				switch {
				case errors.Is(err, ax.ErrConflict) && !errors.Is(err, ax.ErrCommitUnknown):
					conflicts.Add(1)
				case err != nil || !ok:
					other.Add(1)
					first.Do(func() { b.Errorf("%s %s: issued=%v err=%v", op, id, ok, err) })
				default:
					committed[i] = true
				}
			}
		})
	}
	b.ResetTimer()
	close(start)
	wg.Wait()
	b.StopTimer()
	slices.Sort(latency)
	successes := b.N - int(conflicts.Load()+other.Load())
	b.ReportMetric(float64(successes), "success")
	b.ReportMetric(float64(successes)/b.Elapsed().Seconds(), "success/s")
	b.ReportMetric(float64(conflicts.Load()), "conflicts")
	b.ReportMetric(float64(other.Load()), "other-errors")
	b.ReportMetric(float64(latency[(99*b.N-1)/100])/1000, "p99-us")
	s.report(b)
	if reportWrites != nil {
		reportWrites(successes)
	}
	after, err := admin.Outbox().Status(c)
	if err != nil || after.Pending != before.Pending+uint64(successes) || s.calls.Load() != uint64(b.N) {
		b.Fatalf("writes=%d successes=%d before=%+v after=%+v err=%v", s.calls.Load(), successes, before, after, err)
	}
	// Check both sides of each commit, including rollback on exhausted retries.
	for i, ok := range committed {
		id := "g" + strconv.Itoa(i)
		hash := id
		if op == "exchange" {
			hash = "at" + id
		}
		err := s.View(c, func(r ax.Reader) error {
			g, ge := r.Grant(c, ax.GrantID(id))
			tok, te := r.Token(c, model.Digest(hash))
			if !ok && errors.Is(ge, ax.ErrNotFound) && errors.Is(te, ax.ErrNotFound) {
				return nil
			}
			w := writers[i%len(writers)]
			if !ok || ge != nil || te != nil || tok.GrantID != g.ID || g.ClientID != w.access.ClientID || g.Subject != w.access.Subject || string(g.SessionRef) != w.session {
				return fmt.Errorf("%s committed=%v grant=%v credential=%v", id, ok, ge, te)
			}
			return nil
		})
		if err != nil {
			b.Fatal(err)
		}
	}
}
