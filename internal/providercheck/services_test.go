package providercheck_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	ax "github.com/apus-run/authxly"
)

type metadata struct {
	Inspect string `json:"introspection_endpoint"`
	Revoke  string `json:"revocation_endpoint"`
}

func resource(_ context.Context, id, secret string) (string, error) {
	if secret != "resource-test" {
		return "", ax.ErrDenied
	}
	switch id {
	case "rs":
		return "api", nil
	case "other":
		return "other", nil
	case "down":
		return "", errors.New("dependency unavailable")
	}
	return "", ax.ErrDenied
}
func services(t *testing.T, c context.Context, cl *http.Client, p *oidc.Provider, m metadata, secret string, a, b *oauth2.Token, logout func()) {
	t.Helper()
	call := func(endpoint, user, pw, token string, status int) []byte {
		t.Helper()
		req, e := http.NewRequest("POST", endpoint, strings.NewReader(url.Values{"token": {token}}.Encode()))
		check(t, e)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(user, pw)
		res, e := cl.Do(req)
		check(t, e)
		defer res.Body.Close()
		data, e := io.ReadAll(res.Body)
		check(t, e)
		if res.StatusCode != status || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("status %d want %d", res.StatusCode, status)
		}
		if endpoint == m.Revoke && status == 200 && len(data) != 0 {
			t.Fatal("revocation response")
		}
		return data
	}
	inspect := func(id, token, want string) {
		data := call(m.Inspect, id, "resource-test", token, 200)
		var v map[string]any
		check(t, json.Unmarshal(data, &v))
		if want == "" {
			if len(v) != 1 || v["active"] != false {
				t.Fatal("inactive disclosure")
			}
			return
		}
		if v["active"] != true || v["client_id"] != want || v["sub"] != "alice" || v["aud"] != "api" || v["exp"] == nil {
			t.Fatal("active claims")
		}
	}
	call(m.Inspect, "web", secret, a.AccessToken, 401)
	call(m.Inspect, "down", "resource-test", a.AccessToken, 503)
	call(m.Revoke, "web", "wrong", a.AccessToken, 401)
	call(m.Revoke, "web", secret, "", 400)
	inspect("other", a.AccessToken, "")
	inspect("rs", "unknown", "")
	call(m.Revoke, "sign", "b-"+secret, a.AccessToken, 200)
	inspect("rs", a.AccessToken, "web")
	inspect("rs", b.AccessToken, "sign")
	call(m.Revoke, "web", secret, "unknown", 200)
	for range 2 {
		call(m.Revoke, "web", secret, a.AccessToken, 200)
	}
	inspect("rs", a.AccessToken, "")
	inspect("rs", b.AccessToken, "sign")
	if _, e := p.UserInfo(c, oauth2.StaticTokenSource(a)); e == nil {
		t.Fatal("revoked token accepted")
	}
	_, e := p.UserInfo(c, oauth2.StaticTokenSource(b))
	check(t, e)
	logout()
	inspect("rs", b.AccessToken, "")
}
