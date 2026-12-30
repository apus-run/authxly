package memory

import (
	"context"
	"sync"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/storebench"
	"github.com/apus-run/authxly/storetest"
)

func TestContract(t *testing.T) {
	storetest.Run(t, New())
	t.Run("protected", func(t *testing.T) {
		s, err := ax.ProtectStore(ax.Namespace(New(), "tenant"), make([]byte, 32))
		if err != nil {
			t.Fatal(err)
		}
		storetest.Run(t, s)
	})
}

func TestReadSnapshotDoesNotBlockOnOpenWriteTx(t *testing.T) {
	ctx := t.Context()
	scoped := ax.Namespace(New(), "tenant-a")
	l := ax.Ledger{Store: scoped}

	if err := l.Begin(ctx, "p1", "ref", "proof", "q", time.Now()); err != nil {
		t.Fatal(err)
	}
	if ok, err := l.Approve(ctx, "c1", "ref", []byte("payload"), "p1"); err != nil || !ok {
		t.Fatalf("approve failed: ok=%v err=%v", ok, err)
	}
	if ok, err := l.Publish(ctx, "c1", "ref", "tok1"); err != nil || !ok {
		t.Fatalf("publish failed: ok=%v err=%v", ok, err)
	}

	readCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	err := scoped.Update(ctx, func(tx ax.Tx) error {
		if err := tx.Delete(ctx, "t/tok1"); err != nil {
			return err
		}
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				ref, payload, exp, err := l.InspectToken(readCtx, "tok1")
				if err != nil || ref != "ref" || string(payload) != "payload" || exp.IsZero() {
					t.Errorf("unexpected InspectToken: ref=%q payload=%q exp=%v err=%v", ref, payload, exp, err)
				}
			})
		}
		wg.Wait()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func BenchmarkStore(b *testing.B) {
	storebench.Run(b, New())
}
