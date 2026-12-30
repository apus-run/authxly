package authxly

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strconv"
)

// Reader is valid only within the callback. Get returns an independent copy
// or ErrNotFound. Reads in a successful View share one logical snapshot.
type Reader interface {
	Get(context.Context, string) ([]byte, error)
}

// Tx reads its own writes. Set copies its input and Delete is idempotent.
type Tx interface {
	Reader
	Set(context.Context, string, []byte) error
	Delete(context.Context, string) error
}

// Store owns transaction boundaries. View calls its callback once. Update
// may retry a bounded number of times only after a proven, uncommitted
// storage conflict. Never retry callback errors, cancellation or an unknown
// commit outcome. Return ErrCommitUnknown when a commit cannot be confirmed.
// Callbacks must not retain the reader/transaction or perform external effects.
type Store interface {
	View(context.Context, func(Reader) error) error
	Update(context.Context, func(Tx) error) error
}

// Get reads one key and discards the result if the snapshot fails.
func Get(ctx context.Context, s Store, key string) ([]byte, error) {
	if ctx == nil || s == nil {
		return nil, ErrInvalid
	}
	var value []byte
	var readErr error
	err := s.View(ctx, func(r Reader) error {
		value, readErr = r.Get(ctx, key)
		// Absence is a snapshot result. Do not report it if the backend
		// subsequently rejects the snapshot.
		if errors.Is(readErr, ErrNotFound) {
			return nil
		}
		return readErr
	})
	if err != nil {
		return nil, err
	}
	if readErr != nil {
		return nil, readErr
	}
	return value, nil
}

func fingerprint(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

// UpdateOnce records a receipt in the same transaction as the consumer's
// mutation. The key must identify exactly one immutable operation in this
// namespace. The callback can run more than once, but its changes commit
// only once. It must only modify the supplied Tx, never an external service.
func UpdateOnce(c context.Context, s Store, id string, fn func(Tx) error) error {
	if c == nil || s == nil || id == "" || fn == nil {
		return ErrInvalid
	}
	key := "receipt/" + fingerprint(id)
	e := s.Update(c, func(t Tx) error {
		if b, e := t.Get(c, key); !errors.Is(e, ErrNotFound) {
			if e == nil && (len(b) != 1 || b[0] != 1) {
				return errors.New("authxly: invalid receipt")
			}
			return e
		}
		if seen, e := archived(c, t, "receipt", id, nil); e != nil || seen {
			return e
		}
		if e := fn(t); e != nil {
			return e
		}
		return t.Set(c, key, []byte{1})
	})
	if errors.Is(e, ErrCommitUnknown) {
		// Only a positive receipt on the authoritative store resolves ambiguity.
		if b, readErr := Get(c, s, key); readErr == nil && len(b) == 1 && b[0] == 1 {
			return nil
		}
	}
	return e
}

// Namespace applies identical length-delimited prefixes inside and outside Tx.
// Use a stable issuer/tenant identifier. It is not a database ACL.
func Namespace(store Store, id string) Store {
	return scoped{store, strconv.Itoa(len(id)) + ":" + id + ":"}
}

type scoped struct {
	Store
	p string
}

func (s scoped) View(c context.Context, fn func(Reader) error) error {
	if fn == nil {
		return ErrInvalid
	}
	return s.Store.View(c, func(r Reader) error {
		return fn(scopedReader{r, s.p})
	})
}

func (s scoped) Update(c context.Context, fn func(Tx) error) error {
	if fn == nil {
		return ErrInvalid
	}
	return s.Store.Update(c, func(t Tx) error {
		return fn(scopedTx{scopedReader{t, s.p}, t})
	})
}

type scopedReader struct {
	Reader
	p string
}

func (r scopedReader) Get(c context.Context, k string) ([]byte, error) { return r.Reader.Get(c, r.p+k) }

type scopedTx struct {
	scopedReader
	tx Tx
}

func (s scopedTx) Set(c context.Context, k string, v []byte) error { return s.tx.Set(c, s.p+k, v) }
func (s scopedTx) Delete(c context.Context, k string) error        { return s.tx.Delete(c, s.p+k) }

// ProtectStore wraps store with AES-256-GCM authenticated encryption at rest.
// Each record key is bound as AAD so ciphertext cannot be transplanted across keys.
// key must be exactly 32 bytes.
func ProtectStore(store Store, key []byte) (Store, error) {
	if store == nil || len(key) != 32 {
		return nil, ErrInvalid
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	return protectedStore{store: store, aead: aead}, nil
}

const protectedMagic = "v1:"

type protectedStore struct {
	store Store
	aead  cipher.AEAD
}

func (p protectedStore) seal(key string, plain []byte) ([]byte, error) {
	nonce := make([]byte, p.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	out := make([]byte, len(protectedMagic)+len(nonce), len(protectedMagic)+len(nonce)+len(plain)+p.aead.Overhead())
	copy(out, protectedMagic)
	copy(out[len(protectedMagic):], nonce)
	return p.aead.Seal(out, nonce, plain, []byte(key)), nil
}

func (p protectedStore) open(key string, raw []byte) ([]byte, error) {
	ns := p.aead.NonceSize()
	if len(raw) < len(protectedMagic)+ns || string(raw[:len(protectedMagic)]) != protectedMagic {
		return nil, errors.New("authxly: corrupted protected record")
	}
	nonce := raw[len(protectedMagic) : len(protectedMagic)+ns]
	ciphertext := raw[len(protectedMagic)+ns:]
	return p.aead.Open(nil, nonce, ciphertext, []byte(key))
}

func (p protectedStore) View(c context.Context, fn func(Reader) error) error {
	if fn == nil {
		return ErrInvalid
	}
	return p.store.View(c, func(r Reader) error {
		return fn(protectedReader{r, p})
	})
}

func (p protectedStore) Update(c context.Context, fn func(Tx) error) error {
	if fn == nil {
		return ErrInvalid
	}
	return p.store.Update(c, func(t Tx) error {
		return fn(protectedTx{protectedReader{t, p}, t})
	})
}

type protectedReader struct {
	Reader
	parent protectedStore
}

func (r protectedReader) Get(c context.Context, k string) ([]byte, error) {
	raw, err := r.Reader.Get(c, k)
	if err != nil {
		return nil, err
	}
	return r.parent.open(k, raw)
}

type protectedTx struct {
	protectedReader
	tx Tx
}

func (t protectedTx) Set(c context.Context, k string, v []byte) error {
	sealed, err := t.parent.seal(k, v)
	if err != nil {
		return err
	}
	return t.tx.Set(c, k, sealed)
}

func (t protectedTx) Delete(c context.Context, k string) error { return t.tx.Delete(c, k) }
