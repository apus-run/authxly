package oidcclient

import (
	"context"
	"errors"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/kv"
	"github.com/apus-run/authxly/storage/memory"
)

func TestStoreLinkerLifecycleAndNoEmailAutoMerge(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	linker := StoreLinker{
		Store: kv.Namespace(memory.New(), "upstream/links"),
		Now:   func() time.Time { return now },
	}

	aliceExt := ExternalIdentity{
		Issuer:  "https://a.example.com",
		Subject: "ext-alice-001",
	}
	// Another external account from the same issuer (or another issuer) that may
	// present the same email address — MUST NEVER resolve to local-alice.
	sameEmailOtherSub := ExternalIdentity{
		Issuer:  "https://a.example.com",
		Subject: "ext-other-002",
	}
	sameSubOtherIssuer := ExternalIdentity{
		Issuer:  "https://id.example.org",
		Subject: "ext-alice-001",
	}

	if sub, found, err := linker.Lookup(ctx, aliceExt); err != nil || found || sub != "" {
		t.Fatalf("initial lookup = (%q, %v, %v), want (\"\", false, nil)", sub, found, err)
	}

	if err := linker.Link(ctx, aliceExt, "local-alice"); err != nil {
		t.Fatalf("Link failed: %v", err)
	}
	// Re-linking the exact same (Issuer, Subject) -> localSubject is idempotent.
	if err := linker.Link(ctx, aliceExt, "local-alice"); err != nil {
		t.Fatalf("idempotent Link failed: %v", err)
	}
	// Rebinding to a different local subject MUST return ErrConflict.
	if err := linker.Link(ctx, aliceExt, "local-bob"); !errors.Is(err, ax.ErrConflict) {
		t.Fatalf("conflicting Link err = %v, want ax.ErrConflict", err)
	}

	sub, found, err := linker.Lookup(ctx, aliceExt)
	if err != nil || !found || sub != "local-alice" {
		t.Fatalf("Lookup(aliceExt) = (%q, %v, %v), want (\"local-alice\", true, nil)", sub, found, err)
	}

	// Different subject or different issuer MUST NOT match local-alice.
	if s, ok, err := linker.Lookup(ctx, sameEmailOtherSub); err != nil || ok || s != "" {
		t.Fatalf("Lookup(sameEmailOtherSub) = (%q, %v, %v), want miss", s, ok, err)
	}
	if s, ok, err := linker.Lookup(ctx, sameSubOtherIssuer); err != nil || ok || s != "" {
		t.Fatalf("Lookup(sameSubOtherIssuer) = (%q, %v, %v), want miss", s, ok, err)
	}

	// Unlink removes mapping and is idempotent.
	if err := linker.Unlink(ctx, aliceExt); err != nil {
		t.Fatalf("Unlink failed: %v", err)
	}
	if err := linker.Unlink(ctx, aliceExt); err != nil {
		t.Fatalf("second Unlink failed: %v", err)
	}
	if s, ok, err := linker.Lookup(ctx, aliceExt); err != nil || ok || s != "" {
		t.Fatalf("Lookup after Unlink = (%q, %v, %v), want miss", s, ok, err)
	}
}
