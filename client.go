package authxly

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// AllowMachine checks whether a client_credentials request is permitted.
// Identity scopes (openid, profile, email) are always rejected so machine tokens
// never impersonate a human user or OIDC session.
func (h Dependencies) AllowMachine(ctx context.Context, id ServiceIdentity) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if h.Tokens.AllowService == nil || id.ClientID == "" || id.Audience == "" || len(id.Scopes) == 0 {
		return ErrDenied
	}
	seen := make(map[string]bool, len(id.Scopes))
	scopes := make([]string, 0, len(id.Scopes))
	for _, sc := range id.Scopes {
		if sc == "" || strings.ContainsAny(sc, " \t\r\n") || seen[sc] {
			return ErrDenied
		}
		switch sc {
		case "openid", "profile", "email":
			return ErrDenied
		}
		seen[sc] = true
		scopes = append(scopes, sc)
	}
	ok, err := h.Tokens.AllowService(ctx, ServiceIdentity{
		ClientID: id.ClientID,
		Audience: id.Audience,
		Scopes:   scopes,
	})
	if err != nil {
		return err
	}
	if !ok {
		return ErrDenied
	}
	return nil
}

type ServiceIssue struct {
	ClientRevision string // Registration used for authentication, if supplied.
	AccessHash     string
	Identity       ServiceIdentity
	TTL            time.Duration
}

// PublishService commits a machine token without a synthetic user grant.
func (l Ledger) PublishService(c context.Context, in ServiceIssue) (bool, error) {
	a := in.Identity
	if in.AccessHash == "" || a.ClientID == "" || a.Audience == "" || len(a.Scopes) == 0 || in.TTL <= 0 {
		return false, ErrDenied
	}
	for _, sc := range a.Scopes {
		if sc == "openid" || sc == "profile" || sc == "email" {
			return false, ErrDenied
		}
	}
	cl, err := l.externalClient(c, a.ClientID)
	if err != nil {
		return false, err
	}
	err = l.Store.Update(c, func(t Tx) error {
		now := l.now()
		v, found, err := clientAt(c, t, a.ClientID, cl)
		if err != nil {
			return err
		}
		if !found || v.Public || in.ClientRevision != "" && in.ClientRevision != v.Revision || !v.Allows(GrantTypeClientCredentials, a.Audience, a.Scopes) {
			return ErrDenied
		}
		exp := now.Add(in.TTL)
		st := Token{Kind: KindService, Digest: Digest(in.AccessHash), ClientID: ClientID(a.ClientID), Audience: a.Audience, Scopes: a.Scopes, Issuer: l.Issuer, External: cl.ID != "", ClientRevision: v.Revision, SecurityEpoch: v.epoch(), IssuedAt: now, ExpiresAt: exp, RetainUntil: exp}
		if err = t.CreateToken(c, st); err != nil {
			return err
		}
		return l.emit(c, t, EventServiceTokenIssued, in.AccessHash, now)
	})
	return err == nil, err
}

func (l Ledger) InspectServiceToken(c context.Context, hash string) (ServiceIdentity, time.Time, error) {
	mode := l.directory()
	var st Token
	err := l.Store.View(c, func(r Reader) error {
		v, err := r.Token(c, Digest(hash))
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil || v.Kind != KindService || !mode.accepts(v.External) || !v.RevokedAt.IsZero() {
			return err
		}
		if mode != externalDirectory {
			cl, found, e := clientAt(c, r, string(v.ClientID), Client{})
			if e != nil || !found || !cl.acceptsEpoch(v.SecurityEpoch, v.ClientRevision) || !cl.Allows(GrantTypeClientCredentials, v.Audience, v.Scopes) {
				return e
			}
		}
		st = v
		return nil
	})
	if err != nil || st.ClientID == "" || len(st.Scopes) == 0 || !l.now().Before(st.ExpiresAt) || l.Issuer != st.Issuer {
		return ServiceIdentity{}, time.Time{}, err
	}
	if mode == externalDirectory {
		cl, found, e := resolveClient(c, l.Registry, string(st.ClientID))
		if e != nil || !found || !cl.acceptsEpoch(st.SecurityEpoch, st.ClientRevision) || !cl.Allows(GrantTypeClientCredentials, st.Audience, st.Scopes) {
			return ServiceIdentity{}, time.Time{}, e
		}
	}
	return ServiceIdentity{ClientID: string(st.ClientID), Audience: st.Audience, Scopes: st.Scopes}, st.ExpiresAt, nil
}

func (l Ledger) RevokeServiceToken(c context.Context, hash string, owner ClientID) error {
	if hash == "" || owner == "" {
		return ErrDenied
	}
	return l.Store.Update(c, func(t Tx) error {
		now := l.now()
		tok, err := t.Token(c, Digest(hash))
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil || tok.Kind != KindService || !tok.RevokedAt.IsZero() || !now.Before(tok.ExpiresAt) || tok.ClientID != owner || tok.Issuer != l.Issuer {
			return err
		}
		if err = t.RevokeToken(c, tok.Digest, now); err != nil {
			return err
		}
		return l.emit(c, t, EventTokenRevoked, hash, now)
	})
}

// ValidRedirectURI validates a registered or requested redirect URI.
// Confidential clients (public == false) must use HTTPS with a non-empty host.
// Public clients (public == true) additionally allow RFC 8252 native loopback
// IP literals (127.0.0.1 or ::1 over http) and reverse-DNS private-use custom
// URI schemes (e.g. com.example.app:/callback).
// Fragments, userinfo, control/space characters, and reserved OAuth response
// query parameter names are always rejected.
func ValidRedirectURI(raw string, public bool) bool {
	if raw == "" || strings.Contains(raw, "#") || strings.IndexFunc(raw, unicode.IsControl) >= 0 || strings.IndexFunc(raw, unicode.IsSpace) >= 0 {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.User != nil {
		return false
	}
	if u.RawQuery != "" {
		q, err := url.ParseQuery(u.RawQuery)
		if err != nil {
			return false
		}
		for k := range q {
			switch k {
			case "code", "state", "error", "error_description", "error_uri", "iss":
				return false
			}
		}
	}
	switch u.Scheme {
	case "https":
		return u.Host != ""
	case "http":
		if !public {
			return false
		}
		return isLoopbackLiteral(u)
	default:
		if !public {
			return false
		}
		return isPrivateUseScheme(u.Scheme) && (u.Host != "" || u.Path != "")
	}
}

// MatchRedirectURI checks whether requested matches a registered redirect URI.
// Exact string equality is required except for public client RFC 8252 loopback
// registrations with no explicit port, where any valid ephemeral port (1..65535)
// on the exact same IP literal, path, and query is permitted.
func MatchRedirectURI(registered, requested string, public bool) bool {
	if !ValidRedirectURI(registered, public) || !ValidRedirectURI(requested, public) {
		return false
	}
	if registered == requested {
		return true
	}
	if !public {
		return false
	}
	reg, err1 := url.Parse(registered)
	req, err2 := url.Parse(requested)
	if err1 != nil || err2 != nil {
		return false
	}
	if reg.Scheme != "http" || req.Scheme != "http" || !isLoopbackLiteral(reg) || !isLoopbackLiteral(req) {
		return false
	}
	// Ephemeral port matching only applies when the registered loopback URI omits the port.
	if reg.Port() != "" || req.Port() == "" {
		return false
	}
	port, err := strconv.Atoi(req.Port())
	if err != nil || port < 1 || port > 65535 {
		return false
	}
	return reg.Hostname() == req.Hostname() && reg.Path == req.Path && reg.RawPath == req.RawPath && reg.RawQuery == req.RawQuery
}

func isLoopbackLiteral(u *url.URL) bool {
	if u.Host == "" {
		return false
	}
	host := u.Hostname()
	if host != "127.0.0.1" && host != "::1" {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return false
	}
	if p := u.Port(); p != "" {
		port, err := strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return false
		}
	}
	return true
}

func isPrivateUseScheme(scheme string) bool {
	// RFC 8252 §7.1: private-use URI schemes should be reverse-DNS (contain a dot),
	// lowercase, start with a letter, and avoid reserved/unsafe browser schemes.
	if len(scheme) < 3 || !strings.Contains(scheme, ".") {
		return false
	}
	if strings.HasPrefix(scheme, ".") || strings.HasSuffix(scheme, ".") || strings.Contains(scheme, "..") {
		return false
	}
	for i, r := range scheme {
		if i == 0 {
			if r < 'a' || r > 'z' {
				return false
			}
			continue
		}
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '+' {
			continue
		}
		return false
	}
	return true
}

// MinClientSecretBytes is the minimum byte length required for confidential
// OAuth 2.0 client secrets.
const MinClientSecretBytes = 32

const clientSecretHashPrefix = "s256$"

// ClientSecret stores one hashed client credential with an optional expiry
// window for zero-downtime secret rotation. Never store plaintext secrets here.
type ClientSecret struct {
	ID        string
	Hash      string
	ExpiresAt time.Time
}

// HashClientSecret produces a salted HMAC-SHA256 verifier ("s256$<salt>$<mac>")
// for a high-entropy confidential client secret of at least MinClientSecretBytes.
func HashClientSecret(secret string) (string, error) {
	if len(secret) < MinClientSecretBytes {
		return "", ErrDenied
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
	if len(secret) < MinClientSecretBytes {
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
func VerifyClientSecrets(secret string, creds []ClientSecret, now time.Time) bool {
	if len(secret) < MinClientSecretBytes || len(creds) == 0 {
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
	Secrets []ClientSecret
}

// SaveClientSecrets atomically replaces the decoupled hashed credentials for
// clientID under a dedicated storage key separate from ClientView metadata.
// Passing an empty slice removes all stored dynamic secrets for clientID.
func (l Ledger) SaveClientSecrets(c context.Context, clientID string, creds []ClientSecret) error {
	if err := c.Err(); err != nil {
		return err
	}
	if clientID == "" {
		return ErrDenied
	}
	if len(creds) == 0 {
		return l.Store.Update(c, func(t Tx) error {
			return t.StateTx().Delete(c, "csec/"+clientID)
		})
	}
	seen := make(map[string]struct{}, len(creds))
	cloned := make([]ClientSecret, 0, len(creds))
	for _, item := range creds {
		if item.ID == "" {
			return ErrDenied
		}
		if _, _, ok := parseClientSecretHash(item.Hash); !ok {
			return ErrDenied
		}
		if _, dup := seen[item.ID]; dup {
			return ErrDuplicate
		}
		seen[item.ID] = struct{}{}
		cloned = append(cloned, item)
	}
	return l.Store.Update(c, func(t Tx) error {
		return put(c, t, "csec/"+clientID, storedClientSecrets{Secrets: cloned})
	})
}

// VerifyClientSecret verifies clientID and secret against the decoupled secret
// store and checks that any registered ClientView is enabled and confidential.
func (l Ledger) VerifyClientSecret(c context.Context, clientID, secret string) error {
	if err := c.Err(); err != nil {
		return err
	}
	if clientID == "" || len(secret) < MinClientSecretBytes {
		return ErrDenied
	}
	var ok bool
	err := l.Store.View(c, func(r Reader) error {
		var v ClientView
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
		return ErrDenied
	}
	return nil
}
