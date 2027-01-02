package ledger

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/apus-run/authxly/model"
	"github.com/apus-run/authxly/store"
)

type ServiceIssue struct {
	ClientRevision string // Registration used for authentication, if supplied.
	AccessHash     string
	Identity       model.ServiceIdentity
	TTL            time.Duration
}

// PublishService commits a machine token without a synthetic user grant.
func (l Ledger) PublishService(c context.Context, in ServiceIssue) (bool, error) {
	a := in.Identity
	if in.AccessHash == "" || a.ClientID == "" || a.Audience == "" || len(a.Scopes) == 0 || in.TTL <= 0 {
		return false, model.ErrDenied
	}
	for _, sc := range a.Scopes {
		if sc == "openid" || sc == "profile" || sc == "email" {
			return false, model.ErrDenied
		}
	}
	cl, err := l.externalClient(c, a.ClientID)
	if err != nil {
		return false, err
	}
	err = l.Store.Update(c, func(t store.Tx) error {
		now := l.now()
		v, found, err := clientAt(c, t, a.ClientID, cl)
		if err != nil {
			return err
		}
		if !found || v.Public || in.ClientRevision != "" && in.ClientRevision != v.Revision || !v.Allows(model.GrantTypeClientCredentials, a.Audience, a.Scopes) {
			return model.ErrDenied
		}
		exp := now.Add(in.TTL)
		st := model.Token{
			Kind:           model.KindService,
			Digest:         model.Digest(in.AccessHash),
			ClientID:       a.ClientID,
			Audience:       a.Audience,
			Scopes:         a.Scopes,
			Issuer:         l.Issuer,
			External:       cl.ID != "",
			ClientRevision: v.Revision,
			SecurityEpoch:  v.EffectiveEpoch(),
			IssuedAt:       now,
			ExpiresAt:      exp,
			RetainUntil:    exp,
		}
		if err = t.CreateToken(c, st); err != nil {
			return err
		}
		return l.emit(c, t, model.EventServiceTokenIssued, in.AccessHash, now)
	})
	return err == nil, err
}

func (l Ledger) InspectServiceToken(c context.Context, hash string) (model.ServiceIdentity, time.Time, error) {
	mode := l.directory()
	var st model.Token
	err := l.Store.View(c, func(r store.Reader) error {
		v, err := r.Token(c, model.Digest(hash))
		if errors.Is(err, model.ErrNotFound) {
			return nil
		}
		if err != nil || v.Kind != model.KindService || !mode.accepts(v.External) || !v.RevokedAt.IsZero() {
			return err
		}
		if mode != externalDirectory {
			cl, found, e := clientAt(c, r, v.ClientID, model.Client{})
			if e != nil || !found || !cl.AcceptsEpoch(v.SecurityEpoch, v.ClientRevision) || !cl.Allows(model.GrantTypeClientCredentials, v.Audience, v.Scopes) {
				return e
			}
		}
		st = v
		return nil
	})
	if err != nil || st.ClientID == "" || len(st.Scopes) == 0 || !l.now().Before(st.ExpiresAt) || l.Issuer != st.Issuer {
		return model.ServiceIdentity{}, time.Time{}, err
	}
	if mode == externalDirectory {
		cl, found, e := ResolveClient(c, l.Registry, st.ClientID)
		if e != nil || !found || !cl.AcceptsEpoch(st.SecurityEpoch, st.ClientRevision) || !cl.Allows(model.GrantTypeClientCredentials, st.Audience, st.Scopes) {
			return model.ServiceIdentity{}, time.Time{}, e
		}
	}
	return model.ServiceIdentity{ClientID: st.ClientID, Audience: st.Audience, Scopes: st.Scopes}, st.ExpiresAt, nil
}

func (l Ledger) RevokeServiceToken(c context.Context, hash string, owner model.ClientID) error {
	if hash == "" || owner == "" {
		return model.ErrDenied
	}
	return l.Store.Update(c, func(t store.Tx) error {
		now := l.now()
		tok, err := t.Token(c, model.Digest(hash))
		if errors.Is(err, model.ErrNotFound) {
			return nil
		}
		if err != nil || tok.Kind != model.KindService || !tok.RevokedAt.IsZero() || !now.Before(tok.ExpiresAt) || tok.ClientID != owner || tok.Issuer != l.Issuer {
			return err
		}
		if err = t.RevokeToken(c, tok.Digest, now); err != nil {
			return err
		}
		return l.emit(c, t, model.EventTokenRevoked, hash, now)
	})
}

const clientSecretHashPrefix = "s256$"

// HashClientSecret produces a salted HMAC-SHA256 verifier ("s256$<salt>$<mac>")
// for a high-entropy confidential client secret of at least MinClientSecretBytes.
func HashClientSecret(secret string) (string, error) {
	if len(secret) < model.MinClientSecretBytes {
		return "", model.ErrInvalid
	}
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, salt[:])
	_, _ = mac.Write([]byte(secret))
	return clientSecretHashPrefix + hex.EncodeToString(salt[:]) + "$" + hex.EncodeToString(mac.Sum(nil)), nil
}

func parseClientSecretHash(encoded string) ([]byte, []byte, bool) {
	rest, ok := strings.CutPrefix(encoded, clientSecretHashPrefix)
	if !ok {
		return nil, nil, false
	}
	saltHex, macHex, ok := strings.Cut(rest, "$")
	if !ok || strings.Contains(macHex, "$") {
		return nil, nil, false
	}
	salt, err1 := hex.DecodeString(saltHex)
	sum, err2 := hex.DecodeString(macHex)
	if err1 != nil || err2 != nil || len(salt) != 16 || len(sum) != sha256.Size {
		return nil, nil, false
	}
	return salt, sum, true
}

// VerifyClientSecret verifies secret against an encoded hash produced by
// HashClientSecret using constant-time comparison.
func VerifyClientSecret(secret, encodedHash string) bool {
	if len(secret) < model.MinClientSecretBytes {
		return false
	}
	salt, expected, ok := parseClientSecretHash(encodedHash)
	if !ok {
		return false
	}
	mac := hmac.New(sha256.New, salt)
	_, _ = mac.Write([]byte(secret))
	return subtle.ConstantTimeCompare(mac.Sum(nil), expected) == 1
}

// VerifyClientSecrets verifies secret against a set of hashed credentials for
// overlap rotation. Credentials with a non-zero ExpiresAt expire strictly when
// now is equal to or after ExpiresAt (SPEC A26).
func VerifyClientSecrets(secret string, creds []model.ClientSecret, now time.Time) bool {
	if len(secret) < model.MinClientSecretBytes || len(creds) == 0 {
		return false
	}
	matched := 0
	for _, c := range creds {
		if !c.ExpiresAt.IsZero() && !now.Before(c.ExpiresAt) {
			continue
		}
		if VerifyClientSecret(secret, c.Hash) {
			matched = 1
		}
	}
	return matched == 1
}

type storedClientSecrets struct {
	Secrets []model.ClientSecret
}

// SaveClientSecrets atomically replaces the decoupled hashed credentials for
// clientID under a dedicated storage key separate from Client metadata.
// Passing an empty slice removes all stored dynamic secrets for clientID.
func (l Ledger) SaveClientSecrets(c context.Context, clientID string, creds []model.ClientSecret) error {
	if err := c.Err(); err != nil {
		return err
	}
	if clientID == "" {
		return model.ErrInvalid
	}
	if len(creds) == 0 {
		return l.Store.Update(c, func(t store.Tx) error {
			return t.StateTx().Delete(c, "csec/"+clientID)
		})
	}
	seen := make(map[string]struct{}, len(creds))
	cloned := make([]model.ClientSecret, 0, len(creds))
	for _, item := range creds {
		if item.ID == "" {
			return model.ErrInvalid
		}
		if _, _, ok := parseClientSecretHash(item.Hash); !ok {
			return model.ErrInvalid
		}
		if _, dup := seen[item.ID]; dup {
			return model.ErrDuplicate
		}
		seen[item.ID] = struct{}{}
		cloned = append(cloned, item)
	}
	return l.Store.Update(c, func(t store.Tx) error {
		return put(c, t, "csec/"+clientID, storedClientSecrets{Secrets: cloned})
	})
}

// VerifyClientSecret verifies clientID and secret against the decoupled secret
// store and checks that any registered Client is enabled and confidential.
func (l Ledger) VerifyClientSecret(c context.Context, clientID, secret string) error {
	if err := c.Err(); err != nil {
		return err
	}
	if clientID == "" || len(secret) < model.MinClientSecretBytes {
		return model.ErrDenied
	}
	var ok bool
	err := l.Store.View(c, func(r store.Reader) error {
		var v model.Client
		foundView, e := load(c, r, "client/"+clientID, &v)
		if e != nil {
			return e
		}
		if !foundView {
			return nil
		}
		if foundView && (!v.Enabled || v.Public) {
			return nil
		}
		var stored storedClientSecrets
		foundSec, e := load(c, r, "csec/"+clientID, &stored)
		if e != nil || !foundSec {
			return e
		}
		ok = VerifyClientSecrets(secret, stored.Secrets, l.now())
		return nil
	})
	if err != nil {
		return err
	}
	if !ok {
		return model.ErrDenied
	}
	return nil
}
