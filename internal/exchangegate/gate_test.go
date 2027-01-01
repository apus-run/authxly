package exchangegate

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestAdmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g Group
		k := key{"a", "alice"}
		holder, err := g.acquire(t.Context(), k, 1, 3, time.Hour)
		if err != nil || holder == nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		wake := make(chan int, 3)
		for i, c := range []context.Context{t.Context(), ctx, t.Context()} {
			go func() {
				finish, err := g.acquire(c, k, 1, 3, time.Hour)
				if i == 1 {
					if !errors.Is(err, context.Canceled) || finish != nil {
						t.Error("canceled waiter admitted")
					}
				} else if err != nil || finish == nil {
					t.Error("unexpected fallback", i, err)
					return
				}
				wake <- i
				if finish != nil {
					finish()
				}
			}()
			synctest.Wait()
		}
		if finish, err := g.acquire(t.Context(), k, 1, 3, time.Hour); err != nil || finish != nil {
			t.Fatal("full queue must bypass")
		}
		cancel()
		if <-wake != 1 {
			t.Fatal("early admission")
		}
		if finish, err := g.acquire(t.Context(), k, 1, 3, time.Second); err != nil || finish != nil {
			t.Fatal("timeout must bypass")
		}
		deadline, stop := context.WithTimeout(t.Context(), time.Millisecond)
		defer stop()
		if finish, err := g.acquire(deadline, k, 1, 3, time.Second); !errors.Is(err, context.DeadlineExceeded) || finish != nil {
			t.Fatal("missed earlier deadline", err)
		}
		holder()
		if <-wake != 0 || <-wake != 2 {
			t.Fatal("not FIFO")
		}
		synctest.Wait()
		if len(g.queues) != 0 {
			t.Fatal("retained idle queue")
		}
	})
}

func TestHandoffCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g Group
		for range 100 {
			ctx, cancel := context.WithCancel(WithSubject(t.Context(), "hot"))
			holder, err := g.Enter(ctx, "")
			if err != nil || holder == nil {
				t.Fatal(err)
			}
			go func() {
				done, err := g.Enter(ctx, "")
				if done != nil {
					done()
				} else if !errors.Is(err, context.Canceled) {
					t.Errorf("unexpected fallback: %v", err)
				}
			}()
			synctest.Wait()
			go cancel()
			go holder()
			synctest.Wait()
			if len(g.queues) != 0 {
				t.Fatal("leaked slot")
			}
		}
	})
}
