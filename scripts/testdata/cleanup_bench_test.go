package protocol_test

import (
	"strconv"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
)

// BenchmarkCleanup measures complete calls, excluding fixture creation.
// Grants exercise index reads. Plain keys isolate the cost of extra commits.
func BenchmarkCleanup(b *testing.B) {
	protocolStores(b, func(b *testing.B, name string) {
		for _, kind := range []string{"plain", "grant"} {
			b.Run(kind, func(b *testing.B) {
				s := backend(b, name)
				c := b.Context()
				at := time.Now()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					b.StopTimer()
					for start := 0; start < 1000; start += 20 {
						err := s.Update(c, func(tx ax.Tx) error {
							for j := range 20 {
								id := strconv.Itoa(start + j)
								if kind == "plain" {
									key := "receipt/" + id
									if err := tx.StateTx().Set(c, key, []byte("v")); err != nil {
										return err
									}
									if err := tx.StateTx().Expire(c, key, at); err != nil {
										return err
									}
									continue
								}
								err := tx.CreateGrant(c, ax.Grant{
									ID: ax.GrantID(id), Subject: ax.SubjectID(id), ClientID: "web", SessionRef: ax.SessionRef(id),
									GrantType: ax.GrantTypeAuthorizationCode, Issuer: "https://op.example", Audience: "api", Scopes: []string{"read"},
									CreatedAt: at.Add(-time.Minute), RedeemBy: at,
								})
								if err != nil {
									return err
								}
							}
							return nil
						})
						if err != nil {
							b.Fatal(err)
						}
					}
					b.StartTimer()
					n, err := s.DeleteExpired(c, at, 1000)
					if err != nil || n != 1000 {
						b.Fatalf("removed %d: %v", n, err)
					}
				}
			})
		}
	})
}
