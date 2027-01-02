package authxly_test

import (
	ax "github.com/apus-run/authxly"
	"testing"
)

func TestParseIssuer(t *testing.T) {
	for _, bad := range []string{"http://op.example", "https://user@op.example", "https://op.example/", "https://op.example/a/", "https://op.example/a//b", "https://op.example/a/../b", "https://op.example/a%2Fb", "https://op.example/a?", "https://op.example/a#", "https://op.example/.well-known/x", "https://op.example/x\\y"} {
		if _, err := ax.ParseIssuer(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, good := range []string{"https://op.example", "https://localhost:8443/t/acme", "https://[::1]:8443/a-b.c_1/~dev"} {
		if u, err := ax.ParseIssuer(good); err != nil || u.String() != good {
			t.Errorf("rejected %q", good)
		}
	}
}
