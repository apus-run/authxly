package rdb

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	galardb "github.com/apus-run/gala/components/rdb"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/kv"
)

func TestRepeatReads(t *testing.T) {
	s, mr := openMiniRedisStore(t)
	ctx := t.Context()
	if err := s.Update(ctx, func(tx ax.Tx) error {
		if err := tx.StateTx().Set(ctx, "k", []byte("v")); err != nil {
			return err
		}
		return tx.StateTx().Set(ctx, "empty", []byte{})
	}); err != nil {
		t.Fatal(err)
	}
	check := func(r ax.Reader) error {
		for i := range 2 {
			before := mr.CommandCount()
			v, err := r.State().Get(ctx, "k")
			if err != nil || string(v) != "v" {
				t.Fatalf("value %q, err %v", v, err)
			}
			v[0] = 'x'
			b, err := r.State().Get(ctx, "empty")
			if err != nil || b == nil || len(b) != 0 {
				t.Fatal("empty value", err)
			}
			if _, err := r.State().Get(ctx, "absent"); !errors.Is(err, ax.ErrNotFound) {
				t.Fatal(err)
			}
			if i > 0 && mr.CommandCount() != before {
				t.Error("repeated read reached Redis")
			}
		}
		child, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := r.State().Get(child, "k"); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		return nil
	}
	if err := s.View(ctx, check); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(ctx, func(tx ax.Tx) error {
		if err := check(tx); err != nil {
			return err
		}
		if err := tx.StateTx().Set(ctx, "absent", []byte("new")); err != nil {
			return err
		}
		if err := tx.StateTx().Delete(ctx, "k"); err != nil {
			return err
		}
		if v, err := tx.State().Get(ctx, "absent"); err != nil || string(v) != "new" {
			t.Fatal("set hidden", err)
		}
		if _, err := tx.State().Get(ctx, "k"); !errors.Is(err, ax.ErrNotFound) {
			t.Fatal("delete hidden", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// A cached read must not let a stale dependency through commit.
func TestRepeatedReadConflict(t *testing.T) {
	s, _ := openMiniRedisStore(t)
	ctx := t.Context()
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-ready:
			done <- s.Update(ctx, func(other ax.Tx) error { return other.StateTx().Set(ctx, "source", []byte("new")) })
		}
	}()
	calls := 0
	err := s.Update(ctx, func(tx ax.Tx) error {
		calls++
		v, err := tx.State().Get(ctx, "source")
		if calls == 1 {
			if !errors.Is(err, ax.ErrNotFound) {
				t.Fatal(err)
			}
			close(ready)
			if e := <-done; e != nil {
				return e
			}
			if _, e := tx.State().Get(ctx, "source"); !errors.Is(e, ax.ErrNotFound) {
				t.Fatalf("snapshot changed: %v", e)
			}
		} else if err != nil {
			return err
		}
		return tx.StateTx().Set(ctx, "copy", v)
	})
	if err != nil || calls != 2 {
		t.Fatalf("attempts=%d err=%v", calls, err)
	}
	if v, e := ax.Get(ctx, s, "copy"); e != nil || string(v) != "new" {
		t.Fatal("stale write", e)
	}
}

func BenchmarkRedisReads(b *testing.B) {
	addr := os.Getenv("AUTHXLY_REDIS")
	if addr == "" {
		b.Skip("set AUTHXLY_REDIS to a disposable instance")
	}
	p, err := galardb.New(&galardb.Options{Addr: addr})
	if err != nil {
		b.Fatal(err)
	}
	defer p.Close()
	s, err := New(p, WithPrefix(rand.Text()))
	if err != nil {
		b.Fatal(err)
	}
	ctx := b.Context()
	var keys [16]string
	for i := range keys {
		keys[i] = fmt.Sprintf("key%d", i)
	}
	if err := s.Update(ctx, func(tx ax.Tx) error {
		for _, k := range keys {
			if err := tx.StateTx().Set(ctx, k, []byte("value")); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		b.Fatal(err)
	}
	for _, unique := range []int{1, 4, 16} {
		b.Run(fmt.Sprintf("unique-%d", unique), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if err := s.Update(ctx, func(tx ax.Tx) error {
					for i := range keys {
						if _, err := tx.State().Get(ctx, keys[i%unique]); err != nil {
							return err
						}
					}
					return nil
				}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// A scan records versions, not values. It must neither fabricate a hit
// nor discard an already loaded value for the same key.
func TestDueReadCache(t *testing.T) {
	s, mr := openMiniRedisStore(t)
	d := driver{s}
	ctx := t.Context()
	now := time.Unix(1800000000, 0)
	if err := d.Update(ctx, "", func(tx kv.Tx) error {
		if err := tx.Set(ctx, "key", []byte("payload")); err != nil {
			return err
		}
		return tx.Expire(ctx, "key", now)
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.Update(ctx, "", func(tx kv.Tx) error {
		for i := range 2 {
			keys, err := tx.Due(ctx, now, 1)
			if err != nil || len(keys) != 1 || keys[0] != "key" {
				t.Fatalf("scan=%v err=%v", keys, err)
			}
			before := mr.CommandCount()
			v, err := tx.Get(ctx, "key")
			if err != nil || string(v) != "payload" {
				t.Fatalf("after scan: %q err=%v", v, err)
			}
			if i == 1 && mr.CommandCount() != before {
				t.Error("scan discarded cached value")
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
