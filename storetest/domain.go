package storetest

import (
	"errors"
	"slices"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/model"
)

func domain(t *testing.T, s ax.Store) {
	ctx := t.Context()
	now := time.Unix(1800000000, 0).UTC()
	g := ax.Grant{ID: "g", Subject: "alice", ClientID: "web", SessionRef: "session", Issuer: "https://op.example", Audience: "api", GrantType: ax.GrantTypeAuthorizationCode, Scopes: []string{"read", "write"}, CreatedAt: now, ActivatedAt: now, ExpiresAt: now.Add(time.Hour)}
	tok := model.Token{Digest: "digest", Kind: model.KindAccess, GrantID: g.ID, Scopes: []string{"read"}, Audience: g.Audience, IssuedAt: now, ExpiresAt: now.Add(time.Minute), RetainUntil: now.Add(time.Hour)}
	fail := errors.New("roll back")
	write := func(tx ax.Tx) error {
		if err := tx.CreateGrant(ctx, g); err != nil {
			return err
		}
		first, err := tx.Grant(ctx, g.ID)
		if err != nil {
			return err
		}
		first.Scopes[0] = "other"
		again, err := tx.Grant(ctx, g.ID)
		if err != nil {
			return err
		}
		if again.Scopes[0] != "read" {
			return errors.New("grant mutates through read result")
		}
		if err := tx.CreateToken(ctx, tok); err != nil {
			return err
		}
		return tx.AppendEvent(ctx, ax.Event{ID: "event", Issuer: g.Issuer, Kind: ax.EventGrantApproved, Reference: string(g.ID), OccurredAt: now})
	}
	if err := s.Update(ctx, func(tx ax.Tx) error {
		if e := write(tx); e != nil {
			return e
		}
		return fail
	}); !errors.Is(err, fail) {
		t.Fatal(err)
	}
	if err := s.View(ctx, func(r ax.Reader) error {
		if _, err := r.Grant(ctx, g.ID); !errors.Is(err, ax.ErrNotFound) {
			return errors.New("rolled back grant visible")
		}
		if _, err := r.Token(ctx, tok.Digest); !errors.Is(err, ax.ErrNotFound) {
			return errors.New("rolled back token visible")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(ctx, write); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(ctx, write); !errors.Is(err, ax.ErrDuplicate) {
		t.Fatal("duplicate", err)
	}
	g.Scopes[0] = "changed"
	if err := s.View(ctx, func(r ax.Reader) error {
		v, err := r.Grant(ctx, g.ID)
		if err != nil {
			return err
		}
		if !slices.Equal(v.Scopes, []string{"read", "write"}) {
			return errors.New("aliased grant")
		}
		page, err := r.Grants(ctx, ax.GrantQuery{Subject: "alice", Limit: 1})
		if err != nil || len(page.Grants) != 1 {
			return errors.New("missing grant")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if n, err := s.DeleteExpired(ctx, now.Add(2*time.Minute), 10); err != nil || n != 0 {
		t.Fatal("retention", n, err)
	}
	if n, err := s.DeleteExpired(ctx, g.ExpiresAt, 1); err != nil || n != 1 {
		t.Fatal("limit", n, err)
	}
	a, err := ax.NewAdmin(g.Issuer, s)
	if err != nil {
		t.Fatal(err)
	}
	stats, err := a.Outbox().Status(ctx)
	if err != nil || stats.Pending != 1 {
		t.Fatal(stats, err)
	}
}

func expiry(t *testing.T, s ax.Store) {
	ctx := t.Context()
	at := time.Unix(12345, 0).UTC()
	if err := s.Update(ctx, func(tx ax.Tx) error {
		state := tx.StateTx()
		if err := state.Expire(ctx, "too-far", time.Date(2300, 1, 1, 0, 0, 0, 0, time.UTC)); !errors.Is(err, ax.ErrInvalid) {
			return errors.New("out-of-range deadline can wrap")
		}
		for _, k := range []string{"later", "rescheduled", "now"} {
			if err := state.Set(ctx, k, []byte("opaque bytes")); err != nil {
				return err
			}
		}
		if err := state.Expire(ctx, "later", at.Add(time.Hour)); err != nil {
			return err
		}
		if err := state.Expire(ctx, "rescheduled", at); err != nil {
			return err
		}
		if err := state.Expire(ctx, "rescheduled", at.Add(time.Minute)); err != nil {
			return err
		}
		return state.Expire(ctx, "now", at)
	}); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"now", "rescheduled", "later"} {
		if n, err := s.DeleteExpired(ctx, at, 10); err != nil || n != 1 {
			t.Fatalf("expire %s = %d, %v", k, n, err)
		}
		missing(t, s, k)
		if k == "now" {
			expect(t, s, "rescheduled", "opaque bytes")
			at = at.Add(time.Minute)
		} else {
			at = at.Add(time.Hour)
		}
	}
}

// A single grant owns at most one unconsumed refresh credential. Storage
// adapters must enforce the same transitions as the protocol engine.
func lifecycle(t *testing.T, s ax.Store) {
	ctx := t.Context()
	now := time.Unix(1800000000, 0).UTC()
	g := ax.Grant{ID: "g", Subject: "alice", ClientID: "web", SessionRef: "s", GrantType: ax.GrantTypeAuthorizationCode, Audience: "api", Scopes: []string{"read"}, Refresh: true, CreatedAt: now, RedeemBy: now.Add(time.Minute)}
	code := model.Token{Digest: "g", Kind: model.KindCode, GrantID: g.ID, Audience: g.Audience, Scopes: g.Scopes, IssuedAt: now, ExpiresAt: g.RedeemBy, RetainUntil: g.RedeemBy}
	a := model.Activation{GrantID: g.ID, At: now, ExpiresAt: now.Add(time.Hour), FamilyID: "f"}
	rt := model.Token{Digest: "rt", Kind: model.KindRefresh, GrantID: g.ID, Audience: g.Audience, Scopes: g.Scopes, IssuedAt: now, ExpiresAt: a.ExpiresAt, RetainUntil: a.ExpiresAt}
	if err := s.Update(ctx, func(tx ax.Tx) error {
		if err := tx.CreateGrant(ctx, g); err != nil {
			return err
		}
		if err := tx.CreateToken(ctx, code); err != nil {
			return err
		}
		if err := tx.ConsumeToken(ctx, code.Digest, now); err != nil {
			return err
		}
		if err := tx.ActivateGrant(ctx, a); err != nil {
			return err
		}
		return tx.CreateToken(ctx, rt)
	}); err != nil {
		t.Fatal(err)
	}
	next := rt
	next.Digest = "next"
	if err := s.Update(ctx, func(tx ax.Tx) error { return tx.CreateToken(ctx, next) }); !errors.Is(err, ax.ErrConflict) {
		t.Fatalf("second live refresh: %v", err)
	}
	if err := s.Update(ctx, func(tx ax.Tx) error { return tx.ConsumeToken(ctx, code.Digest, now) }); !errors.Is(err, ax.ErrConflict) {
		t.Fatalf("double consumption: %v", err)
	}
	if err := s.Update(ctx, func(tx ax.Tx) error {
		if err := tx.ConsumeToken(ctx, rt.Digest, now); err != nil {
			return err
		}
		if err := tx.CreateToken(ctx, next); err != nil {
			return err
		}
		return tx.RevokeGrant(ctx, model.GrantRevocation{GrantID: g.ID, At: now, Reason: "test"})
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(ctx, func(tx ax.Tx) error { return tx.ConsumeToken(ctx, next.Digest, now) }); !errors.Is(err, ax.ErrConflict) {
		t.Fatalf("consumption after revoke: %v", err)
	}
	if n, err := s.DeleteExpired(ctx, g.RedeemBy, 10); err != nil || n != 1 {
		t.Fatalf("pending deadline removed activated grant: %d %v", n, err)
	}
	if err := s.View(ctx, func(r ax.Reader) error {
		got, err := r.GrantByFamily(ctx, "f")
		if err != nil {
			return err
		}
		if !got.ExpiresAt.Equal(a.ExpiresAt) || got.RevokeReason != "test" {
			return errors.New("grant overwritten")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
