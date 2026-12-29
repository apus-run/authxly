package authxly_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/memory"
)

type commitFailStore struct {
	ax.Store
	commitErr error
	commitOK  bool
}

func (s *commitFailStore) BeginTx(c context.Context) (ax.Tx, error) {
	tx, err := s.Store.BeginTx(c)
	if err != nil {
		return nil, err
	}
	return &commitFailTx{Tx: tx, parent: s}, nil
}

type commitFailTx struct {
	ax.Tx
	parent *commitFailStore
}

func (t *commitFailTx) Commit() error {
	if t.parent.commitOK {
		if err := t.Tx.Commit(); err != nil {
			return err
		}
		return t.parent.commitErr
	}
	_ = t.Tx.Rollback()
	return t.parent.commitErr
}

func TestUpdateCommitUnknownAndUpdateOnce(t *testing.T) {
	c := t.Context()
	base := memory.New()
	wrapped := &commitFailStore{Store: base, commitErr: errors.New("connection reset"), commitOK: false}

	err := ax.Update(c, wrapped, func(tx ax.Tx) error {
		return tx.Set(c, "k", []byte("v"))
	})
	if !errors.Is(err, ax.ErrCommitUnknown) {
		t.Fatalf("expected ErrCommitUnknown, got %v", err)
	}

	// UpdateOnce resolves ambiguity when the commit actually succeeded on the authoritative store.
	wrapped.commitOK = true
	calls := 0
	err = ax.UpdateOnce(c, wrapped, "op-1", func(tx ax.Tx) error {
		calls++
		return tx.Set(c, "invoice", []byte("paid"))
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

	if _, err := ax.ProtectStore(nil, make([]byte, 32)); err == nil {
		t.Fatal("expected error for nil store")
	}
	if _, err := ax.ProtectStore(raw, make([]byte, 16)); err == nil {
		t.Fatal("expected error for short key")
	}

	key := bytes.Repeat([]byte{0x42}, 32)
	ps, err := ax.ProtectStore(raw, key)
	if err != nil {
		t.Fatalf("ProtectStore: %v", err)
	}

	// Plaintext is never stored in raw store.
	if err := ps.Set(ctx, "k/1", []byte("sensitive-grant-data")); err != nil {
		t.Fatalf("Set: %v", err)
	}
	cipherBytes, err := raw.Get(ctx, "k/1")
	if err != nil {
		t.Fatalf("raw.Get: %v", err)
	}
	if bytes.Contains(cipherBytes, []byte("sensitive-grant-data")) {
		t.Fatal("raw store contains plaintext")
	}
	if !bytes.HasPrefix(cipherBytes, []byte("v1:")) {
		t.Fatalf("expected v1: magic prefix, got %q", cipherBytes[:3])
	}

	got, err := ps.Get(ctx, "k/1")
	if err != nil || string(got) != "sensitive-grant-data" {
		t.Fatalf("ps.Get = (%q, %v)", got, err)
	}

	// Cross-key transplant must fail AAD verification.
	if err := raw.Set(ctx, "k/2", cipherBytes); err != nil {
		t.Fatalf("raw.Set transplant: %v", err)
	}
	if _, err := ps.Get(ctx, "k/2"); err == nil {
		t.Fatal("expected AAD failure on transplanted ciphertext")
	}

	// Bit flip tampering must fail authentication.
	tampered := append([]byte(nil), cipherBytes...)
	tampered[len(tampered)-1] ^= 0xff
	_ = raw.Set(ctx, "k/1", tampered)
	if _, err := ps.Get(ctx, "k/1"); err == nil {
		t.Fatal("expected authentication error on tampered ciphertext")
	}

	// Full Ledger flow works transparently over ProtectStore + Namespace.
	now := time.Now().UTC()
	ns := ax.Namespace(ps, "issuer-a")
	l := ax.Ledger{Store: ns, Issuer: "https://a.example.com", Now: func() time.Time { return now }}
	if err := l.Begin(ctx, "i1", "s1", "p1", "q=1", now); err != nil {
		t.Fatalf("Begin over ProtectStore: %v", err)
	}
	if ok, err := l.Approve(ctx, "g1", "s1", []byte(`{"sub":"u1"}`), "i1"); err != nil || !ok {
		t.Fatalf("Approve over ProtectStore: ok=%v err=%v", ok, err)
	}
	if ok, err := l.Publish(ctx, "g1", "s1", "t1"); err != nil || !ok {
		t.Fatalf("Publish over ProtectStore: ok=%v err=%v", ok, err)
	}
	if ref, _, _, err := l.InspectToken(ctx, "t1"); err != nil || ref != "s1" {
		t.Fatalf("InspectToken over ProtectStore = (%q, %v)", ref, err)
	}
	if n, err := l.DeliverEvents(ctx, 10, func(context.Context, ax.Event) error { return nil }); err != nil || n != 3 {
		t.Fatalf("DeliverEvents over ProtectStore = (%d, %v), want (3, nil)", n, err)
	}
}
