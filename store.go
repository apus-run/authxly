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

type Store interface {
	Get(ctx context.Context, key string) ([]byte, error)
	Set(ctx context.Context, key string, value []byte) error
	Delete(ctx context.Context, key string) error
	BeginTx(context.Context) (Tx, error)
}

type Tx interface {
	Get(ctx context.Context, key string) ([]byte, error)
	Set(ctx context.Context, key string, value []byte) error
	Delete(ctx context.Context, key string) error
	Commit() error
	Rollback() error
}

// Update never retries a callback. When Commit returns an error, it is joined
// with ErrCommitUnknown so callers never blindly replay issuance.
func Update(c context.Context, s Store, fn func(Tx) error) error {
	t, e := s.BeginTx(c)
	if e != nil {
		return e
	}
	defer t.Rollback()
	if e = fn(t); e != nil {
		return e
	}
	if e = c.Err(); e != nil {
		return e
	}
	if e = t.Commit(); e != nil {
		return errors.Join(ErrCommitUnknown, e)
	}
	return nil
}

func fingerprint(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

// UpdateOnce records a receipt in the same transaction as the consumer's
// mutation. The key must identify exactly one immutable operation in this
// namespace. fn must only modify the supplied Tx, never an external service.
func UpdateOnce(c context.Context, s Store, id string, fn func(Tx) error) error {
	if id == "" || fn == nil {
		return ErrDenied
	}
	key := "receipt/" + fingerprint(id)
	e := Update(c, s, func(t Tx) error {
		if b, e := t.Get(c, key); !errors.Is(e, ErrNotFound) {
			if e == nil && (len(b) != 1 || b[0] != 1) {
				return errors.New("authxly: invalid receipt")
			}
			return e
		}
		if seen, e := archived(c, t.Get, "receipt", id, nil); e != nil || seen {
			return e
		}
		if e := fn(t); e != nil {
			return e
		}
		return t.Set(c, key, []byte{1})
	})
	if errors.Is(e, ErrCommitUnknown) {
		// Only a positive receipt on the authoritative store resolves ambiguity.
		if b, readErr := s.Get(c, key); readErr == nil && len(b) == 1 && b[0] == 1 {
			return nil
		}
	}
	return e
}

type viewer interface {
	View(context.Context, func(func(context.Context, string) ([]byte, error)) error) error
}

func view(c context.Context, s Store, fn func(func(context.Context, string) ([]byte, error)) error) error {
	if v, ok := s.(viewer); ok {
		return v.View(c, fn)
	}
	return Update(c, s, func(t Tx) error { return fn(t.Get) })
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

func (s scoped) Get(c context.Context, k string) ([]byte, error) { return s.Store.Get(c, s.p+k) }
func (s scoped) Set(c context.Context, k string, v []byte) error { return s.Store.Set(c, s.p+k, v) }
func (s scoped) Delete(c context.Context, k string) error        { return s.Store.Delete(c, s.p+k) }
func (s scoped) BeginTx(c context.Context) (Tx, error) {
	t, e := s.Store.BeginTx(c)
	if e != nil {
		return nil, e
	}
	return scopedTx{t, s.p}, nil
}
func (s scoped) View(c context.Context, fn func(func(context.Context, string) ([]byte, error)) error) error {
	return view(c, s.Store, func(get func(context.Context, string) ([]byte, error)) error {
		return fn(func(ctx context.Context, k string) ([]byte, error) { return get(ctx, s.p+k) })
	})
}

type scopedTx struct {
	Tx
	p string
}

func (s scopedTx) Get(c context.Context, k string) ([]byte, error) { return s.Tx.Get(c, s.p+k) }
func (s scopedTx) Set(c context.Context, k string, v []byte) error { return s.Tx.Set(c, s.p+k, v) }
func (s scopedTx) Delete(c context.Context, k string) error        { return s.Tx.Delete(c, s.p+k) }

// ProtectStore wraps store with AES-256-GCM authenticated encryption at rest.
// Each record key is bound as AAD so ciphertext cannot be transplanted across keys.
// key must be exactly 32 bytes.
func ProtectStore(store Store, key []byte) (Store, error) {
	if store == nil || len(key) != 32 {
		return nil, errors.New("authxly: ProtectStore requires non-nil store and 32-byte key")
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

func (p protectedStore) Get(c context.Context, k string) ([]byte, error) {
	raw, err := p.store.Get(c, k)
	if err != nil {
		return nil, err
	}
	return p.open(k, raw)
}

func (p protectedStore) Set(c context.Context, k string, v []byte) error {
	sealed, err := p.seal(k, v)
	if err != nil {
		return err
	}
	return p.store.Set(c, k, sealed)
}

func (p protectedStore) Delete(c context.Context, k string) error {
	return p.store.Delete(c, k)
}

func (p protectedStore) BeginTx(c context.Context) (Tx, error) {
	tx, err := p.store.BeginTx(c)
	if err != nil {
		return nil, err
	}
	return protectedTx{tx: tx, parent: p}, nil
}

func (p protectedStore) View(c context.Context, fn func(func(context.Context, string) ([]byte, error)) error) error {
	return view(c, p.store, func(get func(context.Context, string) ([]byte, error)) error {
		return fn(func(ctx context.Context, k string) ([]byte, error) {
			raw, err := get(ctx, k)
			if err != nil {
				return nil, err
			}
			return p.open(k, raw)
		})
	})
}

type protectedTx struct {
	tx     Tx
	parent protectedStore
}

func (t protectedTx) Get(c context.Context, k string) ([]byte, error) {
	raw, err := t.tx.Get(c, k)
	if err != nil {
		return nil, err
	}
	return t.parent.open(k, raw)
}

func (t protectedTx) Set(c context.Context, k string, v []byte) error {
	sealed, err := t.parent.seal(k, v)
	if err != nil {
		return err
	}
	return t.tx.Set(c, k, sealed)
}

func (t protectedTx) Delete(c context.Context, k string) error { return t.tx.Delete(c, k) }
func (t protectedTx) Commit() error                            { return t.tx.Commit() }
func (t protectedTx) Rollback() error                          { return t.tx.Rollback() }
