package authxly_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/model"
	"github.com/apus-run/authxly/storage/kv"
	"github.com/apus-run/authxly/storage/memory"
	port "github.com/apus-run/authxly/store"
)

type commitFailStore struct {
	ax.Store
	commitErr error
	commitOK  bool
}

func (s *commitFailStore) Update(c context.Context, fn func(ax.Tx) error) error {
	err := s.Store.Update(c, func(tx ax.Tx) error {
		if err := fn(tx); err != nil {
			return err
		}
		if !s.commitOK && s.commitErr != nil {
			return errors.Join(ax.ErrCommitUnknown, s.commitErr)
		}
		return nil
	})
	if err == nil && s.commitErr != nil {
		return errors.Join(ax.ErrCommitUnknown, s.commitErr)
	}
	return err
}

func setValue(ctx context.Context, store ax.Store, key string, value []byte) error {
	return store.Update(ctx, func(tx ax.Tx) error { return tx.StateTx().Set(ctx, key, value) })
}

func TestUpdateCommitUnknownAndUpdateOnce(t *testing.T) {
	c := t.Context()
	base := memory.New()
	wrapped := &commitFailStore{Store: base, commitErr: errors.New("connection reset"), commitOK: false}

	err := wrapped.Update(c, func(tx ax.Tx) error {
		return tx.StateTx().Set(c, "k", []byte("v"))
	})
	if !errors.Is(err, ax.ErrCommitUnknown) {
		t.Fatalf("expected ErrCommitUnknown, got %v", err)
	}

	// UpdateOnce resolves ambiguity when the commit actually succeeded on the authoritative store.
	wrapped.commitOK = true
	calls := 0
	err = ax.UpdateOnce(c, wrapped, "op-1", func(tx ax.Tx) error {
		calls++
		return tx.StateTx().Set(c, "invoice", []byte("paid"))
	})
	if err != nil || calls != 1 {
		t.Fatalf("UpdateOnce lost-ack recovery: err=%v calls=%d", err, calls)
	}
	// Repeating the same operation ID is a no-op.
	wrapped.commitErr = nil
	if err := ax.UpdateOnce(c, wrapped, "op-1", func(tx ax.Tx) error {
		calls++
		return nil
	}); err != nil || calls != 1 {
		t.Fatalf("UpdateOnce duplicate execution: err=%v calls=%d", err, calls)
	}
}

func TestProtectStoreAtRest(t *testing.T) {
	ctx := context.Background()
	raw := memory.New()

	if _, err := kv.Protect(nil, make([]byte, 32)); err == nil {
		t.Fatal("expected error for nil store")
	}
	if _, err := kv.Protect(raw, make([]byte, 16)); err == nil {
		t.Fatal("expected error for short key")
	}

	key := bytes.Repeat([]byte{0x42}, 32)
	ps, err := kv.Protect(raw, key)
	if err != nil {
		t.Fatalf("ProtectStore: %v", err)
	}

	// Plaintext is never stored in raw store.
	if err := setValue(ctx, ps, "k/1", []byte("sensitive-grant-data")); err != nil {
		t.Fatalf("Set: %v", err)
	}
	cipherBytes, err := ax.Get(ctx, raw, "k/1")
	if err != nil {
		t.Fatalf("raw.Get: %v", err)
	}
	if bytes.Contains(cipherBytes, []byte("sensitive-grant-data")) {
		t.Fatal("raw store contains plaintext")
	}
	if !bytes.HasPrefix(cipherBytes, []byte("v1:")) {
		t.Fatalf("expected v1: magic prefix, got %q", cipherBytes[:3])
	}

	got, err := ax.Get(ctx, ps, "k/1")
	if err != nil || string(got) != "sensitive-grant-data" {
		t.Fatalf("ps.Get = (%q, %v)", got, err)
	}

	// Cross-key transplant must fail AAD verification.
	if err := setValue(ctx, raw, "k/2", cipherBytes); err != nil {
		t.Fatalf("raw.Set transplant: %v", err)
	}
	if _, err := ax.Get(ctx, ps, "k/2"); err == nil {
		t.Fatal("expected AAD failure on transplanted ciphertext")
	}

	// Bit flip tampering must fail authentication.
	tampered := append([]byte(nil), cipherBytes...)
	tampered[len(tampered)-1] ^= 0xff
	_ = setValue(ctx, raw, "k/1", tampered)
	if _, err := ax.Get(ctx, ps, "k/1"); err == nil {
		t.Fatal("expected authentication error on tampered ciphertext")
	}

	// Full Ledger flow works transparently over ProtectStore + Namespace.
	now := time.Now().UTC()
	ns := kv.Namespace(ps, "issuer-a")
	l := ledger.Ledger{Store: ns, Issuer: "https://a.example.com", Now: func() time.Time { return now }}
	if err := l.Begin(ctx, "i1", "s1", "p1", "q=1", now); err != nil {
		t.Fatalf("Begin over ProtectStore: %v", err)
	}
	if ok, err := l.Approve(ctx, "g1", "s1", []byte(`{"sub":"u1"}`), "i1"); err != nil || !ok {
		t.Fatalf("Approve over ProtectStore: ok=%v err=%v", ok, err)
	}
	if ok, err := l.Publish(ctx, "g1", "s1", "t1"); err != nil || !ok {
		t.Fatalf("Publish over ProtectStore: ok=%v err=%v", ok, err)
	}
	if token, err := l.InspectAccessToken(ctx, "t1"); err != nil || token.SessionRef != "s1" {
		t.Fatalf("InspectAccessToken over ProtectStore = (%q, %v)", token.SessionRef, err)
	}
	if n, err := l.DeliverEvents(ctx, 10, func(context.Context, ax.Event) error { return nil }); err != nil || n != 3 {
		t.Fatalf("DeliverEvents over ProtectStore = (%d, %v), want (3, nil)", n, err)
	}
}

func TestKVRejectsLossyIdentifiers(t *testing.T) {
	ctx := t.Context()
	s := memory.New()
	now := time.Now()
	err := s.Update(ctx, func(tx ax.Tx) error {
		return tx.CreateToken(ctx, model.Token{
			Kind: model.KindService, Digest: "\xff", ClientID: "web", ClientRevision: "1",
			Scopes: []string{"read"}, Audience: "api", IssuedAt: now,
			ExpiresAt: now.Add(time.Hour), RetainUntil: now.Add(time.Hour),
		})
	})
	if !errors.Is(err, ax.ErrInvalid) {
		t.Fatalf("lossy token key accepted: %v", err)
	}
}

func TestKVRejectsLossyGrantData(t *testing.T) {
	ctx := t.Context()
	s := memory.New()
	now := time.Now()
	g := ax.Grant{ID: "g", Subject: "alice", ClientID: "web", GrantType: ax.GrantTypeDeviceCode, Audience: "api", Scopes: []string{"read"}, CreatedAt: now, ActivatedAt: now, ExpiresAt: now.Add(time.Hour)}
	for _, bad := range []func(*ax.Grant){
		func(g *ax.Grant) { g.Subject = "\xff" },
		func(g *ax.Grant) { g.Audience = "\xff" },
		func(g *ax.Grant) { g.ClientRevision = "\xff" },
	} {
		v := g
		bad(&v)
		if err := s.Update(ctx, func(tx ax.Tx) error { return tx.CreateGrant(ctx, v) }); !errors.Is(err, ax.ErrInvalid) {
			t.Fatalf("lossy grant accepted: %v", err)
		}
	}
	if err := s.Update(ctx, func(tx ax.Tx) error { return tx.CreateGrant(ctx, g) }); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(ctx, func(tx ax.Tx) error {
		return tx.RevokeGrant(ctx, model.GrantRevocation{GrantID: g.ID, At: now, Reason: "\xff"})
	}); !errors.Is(err, ax.ErrInvalid) {
		t.Fatalf("lossy reason accepted: %v", err)
	}
}

func TestQueueDecorationIsolation(t *testing.T) {
	ctx := t.Context()
	raw := memory.New()
	sealed, err := kv.Protect(raw, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	a := kv.Namespace(sealed, "a")
	if err := a.Update(ctx, func(tx ax.Tx) error { return tx.Enqueue(ctx, "mail", time.Time{}, []byte("private body")) }); err != nil {
		t.Fatal(err)
	}
	read := func(s ax.Store) []port.Job {
		var page []port.Job
		if err := s.View(ctx, func(r ax.Reader) error {
			var err error
			page, err = r.Jobs(ctx, port.QueueQuery{Queue: "mail", Limit: 1})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return page
	}
	if page := read(kv.Namespace(raw, "a")); len(page) != 1 || bytes.Contains(page[0].Item, []byte("private body")) {
		t.Fatal("plaintext visible")
	}
	if len(read(kv.Namespace(sealed, "b"))) != 0 {
		t.Fatal("queue crossed partitions")
	}
	if page := read(a); len(page) != 1 || string(page[0].Item) != "private body" {
		t.Fatal("queue decode failed")
	}
}
