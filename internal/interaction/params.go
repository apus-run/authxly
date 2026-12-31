package interaction

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"time"

	"github.com/apus-run/authxly/internal/ledger"
)

const maxMaxAgeSeconds = int64(1) << 32

// ParsePrompt validates the OIDC prompt parameter.
// Allowed values: none, login, consent (space-separated, no duplicates).
// none MUST NOT be combined with any other value.
func ParsePrompt(raw string) (force, consent, none bool, err error) {
	if raw == "" {
		return false, false, false, nil
	}
	parts := strings.Split(raw, " ")
	seen := make(map[string]bool, len(parts))
	for _, p := range parts {
		if p == "" || seen[p] {
			return false, false, false, ledger.ErrDenied
		}
		seen[p] = true
		switch p {
		case "none":
			none = true
		case "login":
			force = true
		case "consent":
			consent = true
		default:
			return false, false, false, ledger.ErrDenied
		}
	}
	if none && (force || consent) {
		return false, false, false, ledger.ErrDenied
	}
	return force, consent, none, nil
}

// ParseMaxAge parses the OIDC max_age parameter (non-negative integer seconds).
func ParseMaxAge(raw string) (*time.Duration, error) {
	if raw == "" {
		return nil, nil
	}
	for i := range len(raw) {
		if raw[i] < '0' || raw[i] > '9' {
			return nil, ledger.ErrDenied
		}
	}
	secs, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || secs < 0 || secs > maxMaxAgeSeconds {
		return nil, ledger.ErrDenied
	}
	d := time.Duration(secs) * time.Second
	return &d, nil
}

// Digest returns the lowercase hex SHA-256 digest of s.
func Digest(s string) string {
	b := sha256.Sum256([]byte(s))
	return hex.EncodeToString(b[:])
}

// RandomToken returns a 256-bit cryptographically random hex string.
func RandomToken() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
