package check

import "testing"

func TestResource(t *testing.T) {
	for _, raw := range []string{
		"urn:example:billing", "https://[2001:db8::1]:8443/a%5Bb%5D",
		"https://[::ffff:192.0.2.1]/", "custom://[vA.test:1]/a",
		"https://api.example/a?filter=%5B1%5D&ref=foo?bar",
		"urn:foo%5Bbar%5D", "file:///a", "custom://u:p@host:123/a@b;v=1", "https://%61pi.example/",
	} {
		if !Resource(raw) {
			t.Errorf("rejected %q", raw)
		}
	}
	for _, raw := range []string{
		"", "/path", "1bad:x", "https:opaque", "https://:80/a", "https://a/#",
		"https://api.example/a[b]", "urn:foo[bar]", "https://example/?q=[]",
		"https://[name]/", "https://[127.0.0.1]/", "https://[::1]extra/", "https://[::1]:oops/",
		"https://un[bracketed]/", "https://user[x]@example/", "https://u@x@y", "https://::1/",
		"urn:bad%xy", "urn:bad#x", "https://api.example/?a=%", "urn:bad value", "urn:例子",
	} {
		if Resource(raw) {
			t.Errorf("accepted %q", raw)
		}
	}
}
