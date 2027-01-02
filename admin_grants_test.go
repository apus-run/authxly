package authxly_test

import (
	"errors"
	"fmt"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/memory"
	"github.com/apus-run/authxly/storetest"
)

func TestAdminGrants(t *testing.T) {
	ctx := t.Context()
	const issuer = "https://tenant.example"
	s := memory.New()
	now := time.Now()
	if err := s.Update(ctx, func(t ax.Tx) error {
		for i := 0; i < 7; i++ {
			sub := ax.SubjectID("alice")
			if i == 3 {
				sub = "bob"
			}
			g := ax.Grant{ID: ax.GrantID(fmt.Sprint(i)), Subject: sub, ClientID: "app", SessionRef: ax.SessionRef(fmt.Sprint(i % 2)), Issuer: issuer, Audience: "api", Scopes: []string{"read"}, GrantType: ax.GrantTypeDeviceCode, CreatedAt: now, ActivatedAt: now, ExpiresAt: now.Add(time.Hour)}
			if err := t.CreateGrant(ctx, g); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	a, err := ax.NewAdmin(issuer, storetest.RetryOnce(s, nil))
	if err != nil {
		t.Fatal(err)
	}
	if page, err := a.Grants(ctx, ax.GrantQuery{}); err != nil || len(page.Grants) != 0 {
		t.Fatal(page, err)
	}
	q := ax.GrantQuery{Subject: "alice", ClientID: "app", Limit: 2}
	first, err := a.Grants(ctx, q)
	if err != nil || len(first.Grants) != 2 || first.Next == "" {
		t.Fatal(first, err)
	}
	if _, err := a.Grants(ctx, ax.GrantQuery{Subject: "bob", Cursor: first.Next}); !errors.Is(err, ax.ErrInvalid) {
		t.Fatal(err)
	}
	total := 0
	for {
		batch, err := a.RevokeGrants(ctx, q, "withdrawn")
		if err != nil || batch.Revoked > q.Limit {
			t.Fatal(batch, err)
		}
		total += batch.Revoked
		if batch.Next == "" {
			break
		}
		q.Cursor = batch.Next
	}
	if total != 6 {
		t.Fatal(total)
	}
	if again, err := a.RevokeGrants(ctx, ax.GrantQuery{Subject: "alice"}, "again"); err != nil || again.Revoked != 0 {
		t.Fatal(again, err)
	}
	if got, err := a.Outbox().Status(ctx); err != nil || got.Pending != 6 {
		t.Fatal(got, err)
	}
	if got, err := a.Grants(ctx, ax.GrantQuery{Subject: "bob"}); err != nil || len(got.Grants) != 1 || !got.Grants[0].RevokedAt.IsZero() {
		t.Fatal(got, err)
	}
}
