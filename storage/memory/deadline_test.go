package memory

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/apus-run/authxly/storage/kv"
)

func TestDueBreaksTiesByKey(t *testing.T) {
	d := driver{New()}
	ctx := t.Context()
	now := time.Unix(1800000000, 0)
	if err := d.Update(ctx, "", func(tx kv.Tx) error {
		for i := 64; i >= 0; i-- {
			key := fmt.Sprintf("k%02d", i)
			if err := tx.Set(ctx, key, []byte{1}); err != nil {
				return err
			}
			deadline := now
			if i == 64 {
				deadline = now.Add(-time.Second)
			}
			if err := tx.Expire(ctx, key, deadline); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.Update(ctx, "", func(tx kv.Tx) error {
		got, err := tx.Due(ctx, now, 3)
		if !slices.Equal(got, []string{"k64", "k00", "k01"}) {
			t.Errorf("cutoff changed order: %v", got)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
