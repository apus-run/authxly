package rdb

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/storebench"
	"github.com/apus-run/authxly/storage/kv"
	"github.com/apus-run/authxly/storetest"
	galardb "github.com/apus-run/gala/components/rdb"
)

func openMiniRedisStore(t testing.TB, opts ...Option) (*Store, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	p, err := galardb.New(&galardb.Options{Addr: mr.Addr()})
	if err != nil {
		t.Fatalf("open rdb provider: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return New(p, opts...), mr
}

func TestRedisContract(t *testing.T) {
	s, _ := openMiniRedisStore(t)
	storetest.Run(t, func() ax.Store { return kv.Namespace(s, rand.Text()) })
}

func TestLeaseLost(t *testing.T) {
	s, mr := openMiniRedisStore(t, WithLockTTL(100*time.Millisecond), WithPrefix("custom"))
	ctx := t.Context()
	for _, mode := range []string{"view", "update"} {
		t.Run(mode, func(t *testing.T) {
			expire := func() { mr.FastForward(200 * time.Millisecond) }
			var err error
			if mode == "view" {
				err = s.View(ctx, func(r ax.Reader) error { expire(); return nil })
			} else {
				err = s.Update(ctx, func(tx ax.Tx) error {
					if e := tx.StateTx().Set(ctx, "k", []byte("v")); e != nil {
						return e
					}
					expire()
					return nil
				})
			}
			if !errors.Is(err, ErrLockLost) || !errors.Is(err, ax.ErrConflict) || errors.Is(err, ax.ErrCommitUnknown) {
				t.Fatalf("lease loss: %v", err)
			}
			if _, err := ax.Get(ctx, s, "k"); !errors.Is(err, ax.ErrNotFound) {
				t.Fatalf("unexpected write: %v", err)
			}
		})
	}
}

func TestRejectInvalidConfig(t *testing.T) {
	t.Run("nil provider", func(t *testing.T) {
		defer func() {
			if recover() == nil {
				t.Fatal("expected panic on nil provider")
			}
		}()
		New(nil)
	})

	mr := miniredis.RunT(t)
	p, err := galardb.New(&galardb.Options{Addr: mr.Addr()})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })

	for _, bad := range []string{"", "{bad}", "a b"} {
		t.Run("prefix_"+bad, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatalf("expected panic for invalid prefix %q", bad)
				}
			}()
			New(p, WithPrefix(bad))
		})
	}
}

func TestViewLeaseAndCancellation(t *testing.T) {
	s, mr := openMiniRedisStore(t)
	ctx := t.Context()
	err := s.View(ctx, func(r ax.Reader) error {
		blocked, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			done <- s.Update(blocked, func(tx ax.Tx) error { return tx.StateTx().Set(blocked, "x", []byte("new")) })
		}()
		if err := <-done; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("writer bypassed read lease: %v", err)
		}
		mr.FastForward(defaultLockTTL)
		if err := mr.Set(s.lockKey(), "new-owner"); err != nil {
			return err
		}
		return nil
	})
	if !errors.Is(err, ax.ErrConflict) || errors.Is(err, ax.ErrCommitUnknown) {
		t.Fatal("lost snapshot", err)
	}
	if owner, e := mr.Get(s.lockKey()); e != nil || owner != "new-owner" {
		t.Fatal("another owner's lease was released", e)
	}
}

// Drop one reply after Redis has applied the write. Re-sending the Lua
// script would now find the lease gone and misreport a known rollback.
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
				return mr.HGet("{authxly}:kv", "key") == "committed" && dropped.CompareAndSwap(false, true)
			}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	s := New(p)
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
