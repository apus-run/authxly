package fosite

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/internal/protocol"
	"github.com/apus-run/authxly/storage/memory"
)

func TestClientBoundary(t *testing.T) {
	ctx := context.Background()
	reg, err := ax.NewStaticClients(ax.StaticClient{
		Secret: random(),
		Client: ax.Client{
			ID:           "third",
			Revision:     "1",
			Enabled:      true,
			GrantTypes:   []ax.GrantType{ax.GrantTypeAuthorizationCode, ax.GrantTypeRefreshToken},
			Audiences:    []string{"api"},
			RedirectURIs: []string{"https://app.example.org/cb"},
			Scopes:       []string{"read", "openid", "offline_access"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	c := providerConfig{host: protocol.Host{ClientRegistry: reg}, Audience: "api"}
	client, found, err := c.resolveClient(ctx, "third")
	if err != nil || !found {
		t.Fatal("client lookup", err)
	}
	q := url.Values{
		"client_id":             {"third"},
		"redirect_uri":          {"https://app.example.org/cb"},
		"scope":                 {"read"},
		"state":                 {random()},
		"code_challenge":        {random()},
		"code_challenge_method": {"S256"},
		"response_type":         {"code"},
	}
	if err := c.validateRegistration(client, q, nil); err != nil {
		t.Fatal("custom client")
	}
	q.Set("scope", "offline_access")
	if err := c.validateRegistration(client, q, nil); err == nil {
		t.Fatal("accepted offline access with refresh disabled")
	}
	if err := c.validateRegistration(client, q, &ax.RefreshConfig{}); err != nil {
		t.Fatal(err)
	}
	q.Set("scope", "read")
	for key, value := range map[string]string{
		"scope":                 "openid",
		"response_type":         "token",
		"login_hint":            "alice",
		"redirect_uri":          "https://app.example.org/another",
		"code_challenge_method": "plain",
	} {
		prev, had := q[key]
		q.Set(key, value)
		if err := c.validateRegistration(client, q, nil); err == nil {
			t.Fatalf("unexpected Client: %s", key)
		}
		if had {
			q[key] = prev
		} else {
			q.Del(key)
		}
	}
}

// Registration changes after Basic authentication must not transfer the
// request to a newer version of the same client.
func TestGrantRegistration(t *testing.T) {
	const callback = "https://rp.example/cb"
	const secret = "example-client-secret-0123456789abcdef"
	for _, path := range []string{"/par", "/device/authorize"} {
		t.Run(strings.TrimPrefix(path, "/"), func(t *testing.T) {
			dir := ledger.Ledger{Store: memory.New()}
			client, err := dir.SaveClient(t.Context(), ax.Client{
				ID:           "app",
				Enabled:      true,
				RedirectURIs: []string{callback},
				GrantTypes:   []ax.GrantType{ax.GrantTypeAuthorizationCode, ax.GrantTypeDeviceCode},
				Scopes:       []string{"read"},
				Audiences:    []string{"api"},
			})
			if err != nil {
				t.Fatal(err)
			}
			registry := &changingClient{Ledger: dir, client: client}
			h := protocol.Host{
				ClientRegistry: registry,
				Extensions: protocol.Extensions{
					PAR:    &ax.PARConfig{},
					Device: &ax.DeviceConfig{VerificationURI: "https://id.example/device"},
				},
			}
			c := providerConfig{Issuer: "https://id.example", Audience: "api"}
			if err := c.prepareClients(&h); err != nil {
				t.Fatal(err)
			}
			db := ledger.Ledger{Store: memory.New(), Registry: registry, Issuer: c.Issuer}
			form := url.Values{"scope": {"read"}}
			handle := c.beginDeviceAuth
			if path == "/par" {
				handle = c.pushAuthRequest
				form = url.Values{
					"scope":                 {"read"},
					"response_type":         {"code"},
					"code_challenge_method": {"S256"},
					"code_challenge":        {random()},
					"state":                 {random()},
					"redirect_uri":          {callback},
				}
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
	ledger.Ledger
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
	c := providerConfig{Issuer: "https://id.example", Audience: "api"}
	registry, err := ax.NewStaticClients(ax.StaticClient{
		Secret: random(),
		Client: ax.Client{
			ID:         "reports",
			Revision:   "v1",
			Enabled:    true,
			GrantTypes: []ax.GrantType{ax.GrantTypeTokenExchange},
			Scopes:     []string{"read"},
			Audiences:  []string{"reports"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := protocol.Host{ClientRegistry: registry}
	if err := c.prepareClients(&h); err != nil {
		t.Fatal(err)
	}
	v, found, err := h.ResolveClient(t.Context(), "reports")
	if err != nil || !found || !v.Allows(ax.GrantTypeTokenExchange, "reports", []string{"read"}) || v.Allows(ax.GrantTypeTokenExchange, "api", []string{"read"}) {
		t.Fatal("wrong exchange audience", err)
	}
}

func TestExchangeDepthConfiguration(t *testing.T) {
	for _, depth := range []int{-1, 33} {
		h := protocol.Host{Extensions: protocol.Extensions{Exchange: &ax.ExchangeConfig{
			MaxChainDepth: depth,
			Allow: func(context.Context, ax.TokenExchangeRequest) (ax.TokenExchangeDecision, bool, error) {
				return ax.TokenExchangeDecision{}, false, nil
			},
		}}}
		if _, err := handler(providerConfig{Secret: strings.Repeat("s", 32)}, h); err == nil || !strings.Contains(err.Error(), "MaxChainDepth") {
			t.Fatal("invalid exchange depth", depth, err)
		}
	}
}

type badSigningKeys struct{ failure error }

func (k badSigningKeys) SigningKey(context.Context) (ax.SigningKey, error) {
	return ax.SigningKey{}, k.failure
}
func (k badSigningKeys) Keys(context.Context) ([]ax.PublicKey, error) { return nil, k.failure }

func TestInvalidKeySetClassification(t *testing.T) {
	if err := checkKeys(badSigningKeys{}); !errors.Is(err, ax.ErrInvalid) || ax.IsDenied(err) {
		t.Fatal(err)
	}
	for _, err := range []error{context.DeadlineExceeded, errors.Join(ax.ErrCommitUnknown, ax.ErrDenied)} {
		if got := checkKeys(badSigningKeys{err}); !errors.Is(got, err) || ax.IsDenied(got) {
			t.Fatalf("lost dependency error: %v", got)
		}
	}
}
