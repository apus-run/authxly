package model

import (
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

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

// ClientSecret stores one hashed client credential with an optional expiry
// window for zero-downtime secret rotation. Never store plaintext secrets here.
type ClientSecret struct {
	ID        string
	Hash      string
	ExpiresAt time.Time
}
