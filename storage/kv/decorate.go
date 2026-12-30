package kv

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"
	"strconv"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/check"
)

// Namespace applies identical length-delimited prefixes inside and outside Tx.
// Use a stable issuer/tenant identifier. It is not a database ACL.
func Namespace(store Source, id string) *Store {
	return New(scoped{store.kvBackend(), strconv.Itoa(len(id)) + ":" + id + ":"})
}

type scoped struct {
	Backend
	p string
}

func (s scoped) View(c context.Context, fn func(Reader) error) error {
	if fn == nil {
		return ax.ErrInvalid
	}
	return s.Backend.View(c, func(r Reader) error {
		return fn(scopedReader{r, s.p})
	})
}

func (s scoped) Update(c context.Context, fn func(Tx) error) error {
	if fn == nil {
		return ax.ErrInvalid
	}
	return s.Backend.Update(c, func(t Tx) error {
		return fn(scopedTx{scopedReader{t, s.p}, t})
	})
}

type scopedReader struct {
	Reader
	p string
}

func (r scopedReader) Get(c context.Context, k string) ([]byte, error) {
	return r.Reader.Get(c, r.p+k)
}

type scopedTx struct {
	scopedReader
	tx Tx
}

func (s scopedTx) Set(c context.Context, k string, v []byte) error { return s.tx.Set(c, s.p+k, v) }
func (s scopedTx) Delete(c context.Context, k string) error        { return s.tx.Delete(c, s.p+k) }

// Protect wraps store with AES-256-GCM authenticated encryption at rest.
// Each record key is bound as AAD so ciphertext cannot be transplanted across keys.
// key must be exactly 32 bytes.
func Protect(store Source, key []byte) (*Store, error) {
	if check.Nil(store) || len(key) != 32 {
		return nil, ax.ErrInvalid
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	return New(protectedStore{store: store.kvBackend(), aead: aead}), nil
}

const protectedMagic = "v1:"

type protectedStore struct {
	store Backend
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
		return ax.ErrInvalid
	}
	return p.store.View(c, func(r Reader) error {
		return fn(protectedReader{r, p})
	})
}

func (p protectedStore) Update(c context.Context, fn func(Tx) error) error {
	if fn == nil {
		return ax.ErrInvalid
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
