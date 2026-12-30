package fosite

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/memory"
)

func TestClientBoundary(t *testing.T) {
	ctx := context.Background()
	reg, err := ax.NewStaticClients(ax.StaticClient{Secret: random(), Client: ax.Client{ID: "third", Revision: "1", Enabled: true, GrantTypes: []ax.GrantType{ax.GrantTypeAuthorizationCode, ax.GrantTypeRefreshToken}, Audiences: []string{"api"}, RedirectURIs: []string{"https://app.example.org/cb"}, Scopes: []string{"read", "openid", "offline_access"}}})
	if err != nil {
		t.Fatal(err)
	}
	c := Config{registry: reg, Audience: "api"}
	q := url.Values{"client_id": {"third"}, "redirect_uri": {"https://app.example.org/cb"}, "scope": {"read"}, "state": {random()}, "code_challenge": {random()}, "code_challenge_method": {"S256"}, "response_type": {"code"}}
	if _, err := c.registration(ctx, q, nil); err != nil {
		t.Fatal("custom client")
	}
	q.Set("scope", "offline_access")
	if _, err := c.registration(ctx, q, nil); err == nil {
		t.Fatal("accepted offline access with refresh disabled")
	}
	if _, err := c.registration(ctx, q, &ax.RefreshConfig{}); err != nil {
		t.Fatal(err)
	}
	q.Set("scope", "read")
	for key, value := range map[string]string{"scope": "openid", "response_type": "token", "login_hint": "alice", "redirect_uri": "https://app.example.org/another", "code_challenge_method": "plain"} {
		prev, had := q[key]
		q.Set(key, value)
		if _, err := c.registration(ctx, q, nil); err == nil {
			t.Fatalf("unexpected Client: %s", key)
		}
		if had {
			q[key] = prev
		} else {
			q.Del(key)
		}
	}
}

func TestIssuerBoundary(t *testing.T) {
	id := ax.Identity{Subject: "alice", SessionRef: "ref"}
	c := Config{Issuer: "https://one.example", Audience: "a"}
	a := browserProof(c, id, "nonce", "browser")
	c.Issuer = "https://two.example"
	if browserProof(c, id, "nonce", "browser") == a {
		t.Fatal("issuer mismatch accepted")
	}
	c.Issuer = "https://one.example"
	id.Subject = "bob"
	if browserProof(c, id, "nonce", "browser") == a {
		t.Fatal("subject mismatch accepted")
	}
}

// Registration changes after Basic authentication must not transfer the
// request to a newer version of the same client.
func TestGrantRegistration(t *testing.T) {
	const callback = "https://rp.example/cb"
	const secret = "example-client-secret-0123456789abcdef"
	for _, path := range []string{"/par", "/device/authorize"} {
		t.Run(strings.TrimPrefix(path, "/"), func(t *testing.T) {
			dir := ax.Ledger{Store: memory.New()}
			client, err := dir.SaveClient(t.Context(), ax.Client{
				ID: "app", Enabled: true, RedirectURIs: []string{callback},
				GrantTypes: []ax.GrantType{ax.GrantTypeAuthorizationCode, ax.GrantTypeDeviceCode},
				Scopes:     []string{"read"}, Audiences: []string{"api"},
			})
			if err != nil {
				t.Fatal(err)
			}
			registry := &changingClient{Ledger: dir, client: client}
			h := Dependencies{ClientRegistry: registry, PAR: &ax.PARConfig{}, Device: &ax.DeviceConfig{VerificationURI: "https://id.example/device"}}
			c := Config{Issuer: "https://id.example", Audience: "api"}
			if err := c.prepareClients(&h); err != nil {
				t.Fatal(err)
			}
			db := ax.Ledger{Store: memory.New(), Registry: registry, Issuer: c.Issuer}
			form := url.Values{"scope": {"read"}}
			handle := c.beginDeviceAuth
			if path == "/par" {
				handle = c.pushAuthRequest
				form = url.Values{"scope": {"read"}, "response_type": {"code"}, "code_challenge_method": {"S256"}, "code_challenge": {random()}, "state": {random()}, "redirect_uri": {callback}}
			}
			for _, changed := range []bool{true, false} {
				req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.SetBasicAuth("app", secret)
				w := httptest.NewRecorder()
				handle(w, req, db, h)
				if changed {
					if w.Code != 400 || w.Body.String() != `{"error":"invalid_request"}` {
						t.Fatalf("registration change: HTTP %d", w.Code)
					}
				} else if w.Code != http.StatusOK && w.Code != http.StatusCreated {
					t.Fatalf("stable registration: HTTP %d", w.Code)
				}
			}
		})
	}
}

type changingClient struct {
	ax.Ledger
	client ax.Client
}

func (r *changingClient) VerifySecret(ctx context.Context, _ ax.ClientID, _ string) error {
	if r.client.ID == "" {
		return nil
	}
	_, err := r.SaveClient(ctx, r.client)
	r.client = ax.Client{}
	return err
}

func TestExchangeOnlyClient(t *testing.T) {
	c := Config{Issuer: "https://id.example", Audience: "api", Clients: []Client{{
		Secret: random(), Client: ax.Client{ID: "reports", Revision: "v1", Enabled: true,
			GrantTypes: []ax.GrantType{ax.GrantTypeTokenExchange}, Scopes: []string{"read"}, Audiences: []string{"reports"}},
	}}}
	var h Dependencies
	if err := c.prepareClients(&h); err != nil {
		t.Fatal(err)
	}
	v, found, err := h.ResolveClient(t.Context(), "reports")
	if err != nil || !found || !v.Allows(ax.GrantTypeTokenExchange, "reports", []string{"read"}) || v.Allows(ax.GrantTypeTokenExchange, "api", []string{"read"}) {
		t.Fatal("wrong exchange audience", err)
	}
}

type unavailableConsent struct {
	ax.ConsentStore
	writes int
}

func (*unavailableConsent) Find(context.Context, ax.ConsentKey) (ax.RememberedConsent, bool, error) {
	return ax.RememberedConsent{}, false, context.DeadlineExceeded
}

func (s *unavailableConsent) Save(context.Context, ax.ConsentKey, ax.RememberedConsent) error {
	s.writes++
	return nil
}

func TestConsentReadFailure(t *testing.T) {
	db := ax.Ledger{Store: memory.New()}
	client, err := db.SaveClient(t.Context(), ax.Client{
		ID: "web", Enabled: true, GrantTypes: []ax.GrantType{ax.GrantTypeAuthorizationCode},
		Scopes: []string{"read"}, Audiences: []string{"api"}, RedirectURIs: []string{"https://app.example/cb"},
	})
	if err != nil {
		t.Fatal(err)
	}
	c := Config{Audience: "api"}
	store := &unavailableConsent{}
	h := Dependencies{Consents: store}
	if _, _, err := c.rememberedConsent(t.Context(), db, h, "alice", client); err != context.DeadlineExceeded {
		t.Fatalf("missing lookup failure: %v", err)
	}
	c.saveRememberedConsent(t.Context(), db, h, "alice", client, client.Scopes)
	if store.writes != 0 {
		t.Fatal("overwrote prior consent after a failed lookup")
	}
}
