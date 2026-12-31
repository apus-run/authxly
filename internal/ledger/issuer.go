package ledger

import (
	"net/url"
	"path"
	"strings"

	"github.com/apus-run/authxly/model"
)

// ParseIssuer accepts a canonical HTTPS origin with an optional path of
// unreserved ASCII segments. No trailing slash, escapes, query or fragment.
// Use a separate Store namespace for every issuer.
func ParseIssuer(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || raw != "https://"+u.Host+u.Path || strings.HasSuffix(u.Host, ":") {
		return nil, model.ErrInvalid
	}
	if p := u.Path; p != "" {
		if path.Clean(p) != p || p == "/" || strings.HasPrefix(p, "/.well-known/") || p == "/.well-known" {
			return nil, model.ErrInvalid
		}
		for _, c := range p {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("/-._~", c)) {
				return nil, model.ErrInvalid
			}
		}
	}
	return u, nil
}
