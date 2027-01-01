package kv

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"
	"strconv"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/check"
	port "github.com/apus-run/authxly/store"
)

// Namespace applies identical length-delimited prefixes inside and outside Tx.
// Use a stable issuer/tenant identifier. It is not a database ACL.
func Namespace(store Source, id string) *Store {
	b := store.kvBackend()
	return &Store{exchanges: groupOf(store), backend: scoped{b, strconv.Itoa(len(id)) + ":" + id + ":"}}
}

// Match the exact namespace seen by the innermost driver. Encryption
// wrappers may see only part of it, depending on decorator order.
func namespaceOf(b Backend) string {
	switch v := b.(type) {
	case scoped:
		return namespaceOf(v.Backend) + v.prefix
	case protectedStore:
		return namespaceOf(v.store)
	default:
		return ""
	}
}

type scoped struct {
	Backend
	prefix string
}

func (s scoped) View(ctx context.Context, ns string, fn func(Reader) error) error {
	return s.Backend.View(ctx, s.prefix+ns, fn)
}

func (s scoped) Update(ctx context.Context, ns string, fn func(Tx) error) error {
	return s.Backend.Update(ctx, s.prefix+ns, fn)
}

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
	return &Store{exchanges: groupOf(store), backend: protectedStore{store: store.kvBackend(), aead: aead}}, nil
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

func (p protectedStore) View(c context.Context, ns string, fn func(Reader) error) error {
	if fn == nil {
		return ax.ErrInvalid
	}
	return p.store.View(c, ns, func(r Reader) error {
		return fn(protectedReader{r, p, ns})
	})
}

func (p protectedStore) Update(c context.Context, ns string, fn func(Tx) error) error {
	if fn == nil {
		return ax.ErrInvalid
	}
	return p.store.Update(c, ns, func(t Tx) error {
		return fn(protectedTx{protectedReader{t, p, ns}, t})
	})
}

func (r protectedReader) Select(c context.Context, f Filter) ([]port.Job, error) {
	jobs, err := r.Reader.Select(c, f)
	if err != nil {
		return nil, err
	}
	for i, j := range jobs {
		jobs[i].Item, err = r.parent.open(queueAAD(r.ns, j), j.Item)
		if err != nil {
			return nil, err
		}
	}
	return jobs, nil
}

func recordAAD(ns, k string) string { return "record/" + strconv.Itoa(len(ns)) + ":" + ns + k }

func queueAAD(ns string, j port.Job) string {
	return "job/" + strconv.Itoa(len(ns)) + ":" + ns + strconv.Itoa(len(j.Queue)) + ":" + j.Queue + "/" + j.ID
}

type protectedReader struct {
	Reader
	parent protectedStore
	ns     string
}

func (r protectedReader) Get(c context.Context, k string) ([]byte, error) {
	raw, err := r.Reader.Get(c, k)
	if err != nil {
		return nil, err
	}
	return r.parent.open(recordAAD(r.ns, k), raw)
}

type protectedTx struct {
	protectedReader
	tx Tx
}

func (t protectedTx) Set(c context.Context, k string, v []byte) error {
	sealed, err := t.parent.seal(recordAAD(t.ns, k), v)
	if err != nil {
		return err
	}
	return t.tx.Set(c, k, sealed)
}

func (t protectedTx) Delete(c context.Context, k string) error { return t.tx.Delete(c, k) }

func (t protectedTx) Push(c context.Context, j port.Job) error {
	sealed, err := t.parent.seal(queueAAD(t.ns, j), j.Item)
	if err != nil {
		return err
	}
	j.Item = sealed
	return t.tx.Push(c, j)
}

func (t protectedTx) Expire(ctx context.Context, k string, at time.Time) error {
	return t.tx.Expire(ctx, k, at)
}

func (t protectedTx) Due(ctx context.Context, at time.Time, n int) ([]string, error) {
	return t.tx.Due(ctx, at, n)
}

func (t protectedTx) Lease(ctx context.Context, q, id, token string, until time.Time) error {
	return t.tx.Lease(ctx, q, id, token, until)
}

func (t protectedTx) Remove(ctx context.Context, q, id string) error { return t.tx.Remove(ctx, q, id) }
