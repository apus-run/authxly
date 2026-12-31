package authxly_test

import (
	"context"
	"fmt"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/kv"
	"github.com/apus-run/authxly/storage/memory"
)

func ExampleUpdateOnce() {
	ctx := context.Background()
	inbox := kv.Namespace(memory.New(), "billing")
	for range 2 {
		err := ax.UpdateOnce(ctx, inbox, "event-1", func(tx ax.Tx) error {
			return tx.StateTx().Set(ctx, "invoice", []byte("paid"))
		})
		if err != nil {
			panic(err)
		}
	}
	v, err := ax.Get(ctx, inbox, "invoice")
	if err != nil {
		panic(err)
	}
	fmt.Println(string(v))
	// Output: paid
}

func ExampleCheck() {
	allow := ax.PolicyFunc(func(_ context.Context, a ax.Access) (bool, error) {
		return a.ClientID == "portal" && a.Audience == "api" && a.Subject == "alice" && len(a.Scopes) == 1 && a.Scopes[0] == "read", nil
	})
	err := ax.Check(context.Background(), allow, ax.Access{Subject: "alice", ClientID: "portal", Audience: "api", Scopes: []string{"read"}})
	fmt.Println(err == nil)
	// Output: true
}

// Run one maintenance pass from an existing scheduler.
func ExampleAdmin_Worker() {
	ctx := context.Background()
	admin, err := ax.NewAdmin("https://id.example", memory.New())
	if err != nil {
		panic(err)
	}
	worker, err := admin.Worker(ax.WorkerConfig{
		EndSession: func(_ context.Context, ref ax.SessionRef) error {
			// Replace this with an idempotent call to the host session store.
			fmt.Println("end", ref)
			return nil
		},
		Deliver: func(_ context.Context, e ax.Event) error {
			// A real consumer deduplicates by e.ID.
			fmt.Println(e.Kind)
			return nil
		},
	})
	if err != nil {
		panic(err)
	}
	if err := admin.RevokeSession(ctx, "session-1"); err != nil {
		panic(err)
	}
	if _, err := worker.RunOnce(ctx); err != nil {
		panic(err)
	}
	// Output:
	// end session-1
	// session.logout_pending
	// session.ended
}
