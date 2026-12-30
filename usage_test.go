package authxly_test

import (
	"context"
	"fmt"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/memory"
)

func ExampleUpdateOnce() {
	ctx := context.Background()
	inbox := ax.Namespace(memory.New(), "billing")
	for range 2 {
		err := ax.UpdateOnce(ctx, inbox, "event-1", func(tx ax.Tx) error {
			return tx.Set(ctx, "invoice", []byte("paid"))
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
