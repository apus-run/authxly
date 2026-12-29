package authxly

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

type serviceToken struct {
	ClientID       string
	Audience       string
	ClientRevision string
	Payload        []byte
	Expires        time.Time
}

// AllowMachine checks whether a client_credentials request is permitted.
// Identity scopes (openid, profile, email) are always rejected so machine tokens
// never impersonate a human user or OIDC session.
func (h Dependencies) AllowMachine(ctx context.Context, id ServiceIdentity) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if h.AllowService == nil || id.ClientID == "" || id.Audience == "" || len(id.Scopes) == 0 {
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
	ok, err := h.AllowService(ctx, ServiceIdentity{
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

// PublishService atomically persists a machine-to-machine access token bound to
// the client's current ClientView revision (if registered) and emits a
// transactional outbox event.
func (l Ledger) PublishService(c context.Context, hash, clientID, audience string, body []byte, ttl time.Duration) (bool, error) {
	if hash == "" || clientID == "" || audience == "" || len(body) == 0 || ttl <= 0 {
		return false, ErrDenied
	}
	issued := false
	err := Update(c, l.Store, func(t Tx) error {
		now := l.now()
		var rev string
		var v ClientView
		found, e := load(c, t.Get, "client/"+clientID, &v)
		if e != nil {
			return e
		}
		if found {
			if !v.Enabled || v.Public || !slices.Contains(v.Audiences, audience) {
				return ErrDenied
			}
			rev = v.Revision
		}
		exp := now.Add(ttl)
		if e = create(c, t, "st/"+hash, serviceToken{
			ClientID:       clientID,
			Audience:       audience,
			ClientRevision: rev,
			Payload:        slices.Clone(body),
			Expires:        exp,
		}); e != nil {
			return e
		}
		if e = enqueue(c, t, "st", hash, exp); e != nil {
			return e
		}
		if e = l.emit(c, t, EventServiceTokenIssued, hash, now); e != nil {
			return e
		}
		issued = true
		return nil
	})
	return issued && err == nil, err
}

// InspectServiceToken reads one live machine-to-machine token binding.
// The caller must still recheck AllowMachine and audience matching.
func (l Ledger) InspectServiceToken(c context.Context, hash string) ([]byte, time.Time, error) {
	if hash == "" {
		return nil, time.Time{}, nil
	}
	var payload []byte
	var expiry time.Time
	err := view(c, l.Store, func(get func(context.Context, string) ([]byte, error)) error {
		var st serviceToken
		ok, e := load(c, get, "st/"+hash, &st)
		if e != nil || !ok || !l.now().Before(st.Expires) {
			return e
		}
		var v ClientView
		found, e := load(c, get, "client/"+st.ClientID, &v)
		if e != nil {
			return e
		}
		if found && (!v.Enabled || v.Revision != st.ClientRevision) {
			return nil
		}
		payload = st.Payload
		expiry = st.Expires
		return nil
	})
	if err != nil {
		return nil, time.Time{}, err
	}
	return payload, expiry, nil
}

// RevokeServiceToken conditionally removes one machine-to-machine token owned by
// the authenticated client. owns must be a pure in-memory check.
func (l Ledger) RevokeServiceToken(c context.Context, hash string, owns func([]byte) bool) error {
	if hash == "" || owns == nil {
		return ErrDenied
	}
	return Update(c, l.Store, func(t Tx) error {
		now := l.now()
		var st serviceToken
		ok, e := load(c, t.Get, "st/"+hash, &st)
		if e != nil || !ok || !now.Before(st.Expires) || !owns(st.Payload) {
			return e
		}
		if e = t.Delete(c, "st/"+hash); e != nil {
			return e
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

// LookupClient resolves dynamic client metadata by client ID without exposing
// any secret material. Ledger.LookupClient satisfies this signature directly.
type LookupClient func(ctx context.Context, id string) (ClientView, bool, error)

// ClientAuthenticator verifies a confidential client's secret independently of
// ClientView metadata. Return nil on valid credentials, ErrDenied for invalid
// or unknown credentials, or another error on operational failure (fail-closed).
type ClientAuthenticator func(ctx context.Context, clientID, secret string) error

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
		return Update(c, l.Store, func(t Tx) error {
			return t.Delete(c, "csec/"+clientID)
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
	return Update(c, l.Store, func(t Tx) error {
		return put(c, t, "csec/"+clientID, storedClientSecrets{Secrets: cloned})
	})
}

// VerifyClientSecret verifies clientID and secret against the decoupled secret
// store and checks that any registered ClientView is enabled and confidential.
// It satisfies ClientAuthenticator directly.
func (l Ledger) VerifyClientSecret(c context.Context, clientID, secret string) error {
	if err := c.Err(); err != nil {
		return err
	}
	if clientID == "" || len(secret) < MinClientSecretBytes {
		return ErrDenied
	}
	var ok bool
	err := view(c, l.Store, func(get func(context.Context, string) ([]byte, error)) error {
		var v ClientView
		foundView, e := load(c, get, "client/"+clientID, &v)
		if e != nil {
			return e
		}
		if foundView && (!v.Enabled || v.Public) {
			return nil
		}
		var stored storedClientSecrets
		foundSec, e := load(c, get, "csec/"+clientID, &stored)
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
