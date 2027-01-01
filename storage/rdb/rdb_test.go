package rdb

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	galardb "github.com/apus-run/gala/components/rdb"
	"github.com/redis/go-redis/v9"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/storebench"
	"github.com/apus-run/authxly/storage/kv"
	port "github.com/apus-run/authxly/store"
	"github.com/apus-run/authxly/storetest"
)

func openMiniRedisStore(t testing.TB, opts ...Option) (*Store, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	p, err := galardb.New(&galardb.Options{Addr: mr.Addr()})
	if err != nil {
		t.Fatalf("open rdb provider: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	s, err := New(p, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return s, mr
}

func TestRedisContract(t *testing.T) {
	s, _ := openMiniRedisStore(t)
	storetest.Run(t, func() ax.Store { return kv.Namespace(s, rand.Text()) })
}

func TestRealRedisContract(t *testing.T) {
	addr := os.Getenv("AUTHXLY_REDIS")
	if addr == "" {
		t.Skip("set AUTHXLY_REDIS to a disposable instance")
	}
	p, err := galardb.New(&galardb.Options{Addr: addr})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	s, err := New(p, WithPrefix(rand.Text()))
	if err != nil {
		t.Fatal(err)
	}
	storetest.Run(t, func() ax.Store { return kv.Namespace(s, rand.Text()) })
	checkQueueRevisions(t, s)
}

func TestRejectInvalidConfig(t *testing.T) {
	t.Run("nil provider", func(t *testing.T) {
		if s, err := New(nil); s != nil || !errors.Is(err, ax.ErrInvalid) {
			t.Fatalf("invalid configuration: %v %v", s, err)
		}
	})

	mr := miniredis.RunT(t)
	p, err := galardb.New(&galardb.Options{Addr: mr.Addr()})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })

	for _, bad := range []string{"", "{bad}", "a b"} {
		t.Run("prefix_"+bad, func(t *testing.T) {
			if s, err := New(p, WithPrefix(bad)); s != nil || !errors.Is(err, ax.ErrInvalid) {
				t.Fatalf("invalid configuration: %v %v", s, err)
			}
		})
	}
}

// Drop one reply after Redis has applied the write. Re-sending the Lua
// script could duplicate the job or overwrite a concurrent change.
type lostReplyConn struct {
	net.Conn
	drop func() bool
}

func (c lostReplyConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.drop() {
		_ = c.Conn.Close()
		return 0, io.EOF
	}
	return n, err
}

func TestLostCommitReply(t *testing.T) {
	mr := miniredis.RunT(t)
	var dropped atomic.Bool
	p, err := galardb.New(&galardb.Options{
		Addr:       mr.Addr(),
		MaxRetries: 2,
		Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := new(net.Dialer).DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return lostReplyConn{conn, func() bool {
				return mr.HGet("{authxly:}:v:key", "value") == "committed" && dropped.CompareAndSwap(false, true)
			}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	s, err := New(p)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	err = s.Update(t.Context(), func(tx ax.Tx) error {
		calls++
		return tx.StateTx().Set(t.Context(), "key", []byte("committed"))
	})
	if !dropped.Load() || calls != 1 || !errors.Is(err, ax.ErrCommitUnknown) || errors.Is(err, ax.ErrConflict) {
		t.Fatalf("lost reply: dropped=%v calls=%d err=%v", dropped.Load(), calls, err)
	}
	if got, err := ax.Get(t.Context(), s, "key"); err != nil || string(got) != "committed" {
		t.Fatal("write was not committed", err)
	}
}

func BenchmarkStore(b *testing.B) {
	s, _ := openMiniRedisStore(b)
	storebench.Run(b, s)
}

func TestRedisClusterContract(t *testing.T) {
	addrs := os.Getenv("AUTHXLY_REDIS_CLUSTER")
	if addrs == "" {
		t.Skip("set AUTHXLY_REDIS_CLUSTER to disposable cluster addresses")
	}
	cli := redis.NewClusterClient(&redis.ClusterOptions{Addrs: strings.Split(addrs, ","), MaxRedirects: -1})
	p, err := galardb.NewFromUniversalClient(cli)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	s, err := New(p, WithPrefix(rand.Text()))
	if err != nil {
		t.Fatal(err)
	}
	storetest.Run(t, func() ax.Store { return kv.Namespace(s, rand.Text()) })
	checkQueueRevisions(t, s)
}

func TestDeferredBacklog(t *testing.T) {
	s, _ := openMiniRedisStore(t)
	ctx := t.Context()
	now := time.Unix(1800000000, 0)
	if err := s.Update(ctx, func(tx ax.Tx) error {
		for range 300 {
			if err := tx.Enqueue(ctx, "q", now.Add(time.Hour), []byte("later")); err != nil {
				return err
			}
		}
		return tx.Enqueue(ctx, "q", time.Time{}, []byte("ready"))
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(ctx, func(tx ax.Tx) error {
		jobs, err := tx.Claim(ctx, port.Claim{Queue: "q", Now: now, Lease: time.Minute, Limit: 1})
		if err != nil {
			return err
		}
		if len(jobs) != 1 || string(jobs[0].Item) != "ready" {
			return errors.New("unavailable jobs hid ready work")
		}
		return tx.Ack(ctx, jobs[0], now)
	}); err != nil {
		t.Fatal(err)
	}
}

func TestRedisCleanupThousand(t *testing.T) {
	s, _ := openMiniRedisStore(t)
	c := t.Context()
	at := time.Now()
	for i := 0; i < 1000; i += 20 {
		if err := s.Update(c, func(tx ax.Tx) error {
			for j := range 20 {
				k := "receipt/" + strconv.Itoa(i+j)
				if err := tx.StateTx().Set(c, k, []byte{1}); err != nil {
					return err
				}
				if err := tx.StateTx().Expire(c, k, at); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := s.DeleteExpired(c, at, 1000); err != nil || n != 1000 {
		t.Fatal(n, err)
	}
	if n, err := s.DeleteExpired(c, at, 1000); err != nil || n != 0 {
		t.Fatal(n, err)
	}
}
