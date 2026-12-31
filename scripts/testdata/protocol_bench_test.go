package protocol_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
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
	dbstore "github.com/apus-run/authxly/storage/db"
	"github.com/apus-run/authxly/storage/memory"
	redisstore "github.com/apus-run/authxly/storage/rdb"
)

// Count attempts at the public
// callback boundary, including the first attempt of every logical write.
type counted struct {
	ax.Store
	calls, attempts atomic.Uint64
}

func (s *counted) Update(c context.Context, fn func(ax.Tx) error) error {
	s.calls.Add(1)
	return s.Store.Update(c, func(t ax.Tx) error { s.attempts.Add(1); return fn(t) })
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
	if os.Getenv("AX_TEST") == "temporary" {
		b.Run("postgres", func(b *testing.B) { flow(b, "postgres") })
		return
	}
	for _, name := range []string{"memory", "sqlite", "mysql", "redis", "redis-cluster"} {
		if name == "mysql" && os.Getenv("AUTHXLY_MYSQL_DSN") == "" || name == "redis" && os.Getenv("AUTHXLY_REDIS") == "" || name == "redis-cluster" && os.Getenv("AUTHXLY_REDIS_CLUSTER") == "" {
			continue
		}
		b.Run(name, func(b *testing.B) { flow(b, name) })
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
	b.ReportMetric(100*float64(s.attempts.Load()-s.calls.Load())/float64(s.calls.Load()), "retries/100writes")
}
