package check

import (
	"errors"
	"net/netip"
	"regexp"
	"strings"
)

// InvalidTarget distinguishes malformed resource claims in verified request objects.
var InvalidTarget = errors.New("invalid_target")

// RFC 3986 sections 2 and 3. Percent escapes are checked in place so
// encoded delimiters never change the boundaries of a component.
const uriChars = "a-zA-Z0-9._~!$&'()*+,;=\\-"
const escaped = "%[0-9A-Fa-f]{2}"
const userInfo = "(?:(?:[" + uriChars + ":]|" + escaped + ")*@)?"
const regName = "(?:[" + uriChars + "]|" + escaped + ")*"
const ipLiteral = `\[[a-zA-Z0-9._~!$&'()*+,;=:\-]+\]`

var (
	schemePattern = regexp.MustCompile("^[a-zA-Z][a-zA-Z0-9+.-]*$")
	// The first '?' starts the query, which itself may contain '?'.
	pathAndQuery     = regexp.MustCompile("^(?:[" + uriChars + ":@/?]|" + escaped + ")*$")
	authorityPattern = regexp.MustCompile("^" + userInfo + "(" + regName + "|" + ipLiteral + ")(?::[0-9]*)?$")
	ipFuture         = regexp.MustCompile("^[vV][a-fA-F0-9]+\\.[" + uriChars + ":]+$")
)

// Resource accepts absolute URIs, including opaque URIs. Never canonicalize
// an identifier before comparing it to a registered audience.
func Resource(raw string) bool {
	scheme, rest, ok := strings.Cut(raw, ":")
	if !ok || !schemePattern.MatchString(scheme) {
		return false
	}
	webScheme := strings.EqualFold(scheme, "https") || strings.EqualFold(scheme, "http")
	if authority, hasAuthority := strings.CutPrefix(rest, "//"); hasAuthority {
		rest = ""
		if i := strings.IndexAny(authority, "/?"); i >= 0 {
			authority, rest = authority[:i], authority[i:]
		}
		match := authorityPattern.FindStringSubmatch(authority)
		if match == nil || webScheme && match[1] == "" {
			return false
		}
		host := match[1]
		if strings.HasPrefix(host, "[") {
			literal := host[1 : len(host)-1]
			if addr, err := netip.ParseAddr(literal); (err != nil || !addr.Is6()) && !ipFuture.MatchString(literal) {
				return false
			}
		}
	} else if webScheme {
		return false
	}
	return pathAndQuery.MatchString(rest)
}
