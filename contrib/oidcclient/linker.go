// Package oidcclient implements an optional upstream OIDC Relying Party (RP)
// adapter (P2 M3). It stays strictly separated from authxly's OP state and
// links external users strictly by (Issuer, Subject) without auto-merging
// accounts by email address.
package oidcclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/check"
)

// ErrUnlinked indicates that an upstream (Issuer, Subject) identity has no
// explicit local account link. Hosts MUST NOT silently merge accounts by email;
// instead they should either prompt the user to link explicitly or provision a
// new local subject according to host policy.
var ErrUnlinked = errors.New("oidcclient: external identity is not linked")

// ExternalIdentity is the sole stable primary key for an upstream OIDC user.
// Per SPEC §12.3, linking MUST key on (Issuer, Subject) and MUST NOT auto-merge
// accounts sharing an email address.
type ExternalIdentity struct {
	Issuer  string `json:"issuer"`
	Subject string `json:"subject"`
}

// Valid reports whether both Issuer and Subject are non-empty.
func (e ExternalIdentity) Valid() bool {
	return e.Issuer != "" && e.Subject != ""
}

// Key returns a deterministic, collision-resistant SHA-256 hex digest of
// (Issuer, Subject) suitable for storage indexing.
func (e ExternalIdentity) Key() string {
	raw, _ := json.Marshal([]string{e.Issuer, e.Subject})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// AccountLinker maps an upstream (Issuer, Subject) identity to a local host
// subject. Implementations MUST NOT resolve or auto-merge accounts by email.
type AccountLinker interface {
	Lookup(ctx context.Context, ext ExternalIdentity) (localSubject string, found bool, err error)
	Link(ctx context.Context, ext ExternalIdentity, localSubject string) error
	Unlink(ctx context.Context, ext ExternalIdentity) error
}

// StoreLinker persists explicit (Issuer, Subject) -> localSubject mappings in
// an authxly.Store. Wrap Store in a dedicated kv.Namespace to isolate
// upstream account links from OP protocol state.
type StoreLinker struct {
	Store ax.Store
	Now   func() time.Time
}

type linkRecord struct {
	Issuer       string    `json:"issuer"`
	Subject      string    `json:"subject"`
	LocalSubject string    `json:"local_subject"`
	LinkedAt     time.Time `json:"linked_at"`
}

func (l StoreLinker) now() time.Time {
	if l.Now != nil {
		return l.Now().UTC()
	}
	return time.Now().UTC()
}

func linkKey(ext ExternalIdentity) string {
	return "link/" + ext.Key()
}

// Lookup returns the linked local subject for ext, or ("", false, nil) if unlinked.
func (l StoreLinker) Lookup(ctx context.Context, ext ExternalIdentity) (string, bool, error) {
	if check.Nil(l.Store) {
		return "", false, ErrInvalidConfig
	}
	if !ext.Valid() {
		return "", false, ax.ErrDenied
	}
	raw, err := ax.Get(ctx, l.Store, linkKey(ext))
	if errors.Is(err, ax.ErrNotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	var rec linkRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return "", false, err
	}
	if rec.Issuer != ext.Issuer || rec.Subject != ext.Subject || rec.LocalSubject == "" {
		return "", false, ax.ErrDenied
	}
	return rec.LocalSubject, true, nil
}

// Link atomically binds ext to localSubject. Re-linking to the same localSubject
// is idempotent; attempting to rebind ext to a different localSubject returns
// ax.ErrConflict without modifying the existing link.
func (l StoreLinker) Link(ctx context.Context, ext ExternalIdentity, localSubject string) error {
	if check.Nil(l.Store) {
		return ErrInvalidConfig
	}
	if !ext.Valid() || localSubject == "" {
		return ax.ErrDenied
	}
	key := linkKey(ext)
	return l.Store.Update(ctx, func(tx ax.Tx) error {
		raw, err := tx.State().Get(ctx, key)
		if err != nil && !errors.Is(err, ax.ErrNotFound) {
			return err
		}
		if err == nil {
			var existing linkRecord
			if uerr := json.Unmarshal(raw, &existing); uerr != nil {
				return uerr
			}
			if existing.Issuer == ext.Issuer && existing.Subject == ext.Subject && existing.LocalSubject == localSubject {
				return nil
			}
			return ax.ErrConflict
		}
		buf, err := json.Marshal(linkRecord{
			Issuer:       ext.Issuer,
			Subject:      ext.Subject,
			LocalSubject: localSubject,
			LinkedAt:     l.now(),
		})
		if err != nil {
			return err
		}
		return tx.StateTx().Set(ctx, key, buf)
	})
}

// Unlink removes the local link for ext. Removing a non-existent link is a no-op.
func (l StoreLinker) Unlink(ctx context.Context, ext ExternalIdentity) error {
	if check.Nil(l.Store) {
		return ErrInvalidConfig
	}
	if !ext.Valid() {
		return ax.ErrDenied
	}
	return l.Store.Update(ctx, func(tx ax.Tx) error { return tx.StateTx().Delete(ctx, linkKey(ext)) })
}
