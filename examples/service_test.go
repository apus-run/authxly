package consumer

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/contrib/fosite"
	"github.com/apus-run/authxly/storage/memory"
)

// This example shares a temporary secret with a simulated worker.
// In production load a stable client secret and use durable storage.
func Example_service() {
	secret := rand.Text() + rand.Text()
	clients, err := ax.NewStaticClients(ax.StaticClient{
		Secret: secret,
		Client: ax.Client{
			ID:         "worker",
			Revision:   "v1",
			Enabled:    true,
			GrantTypes: []ax.GrantType{ax.GrantTypeClientCredentials},
			Audiences:  []string{"orders"},
			Scopes:     []string{"orders.read"},
		},
	})
	if err != nil {
		panic(err)
	}
	h, err := fosite.NewService(fosite.ServiceConfig{
		Issuer:   "https://id.example",
		Audience: "orders",
		Clients:  clients,
		Store:    memory.New(),
		Allow: func(_ context.Context, s ax.ServiceIdentity) (bool, error) {
			return s.ClientID == "worker" && s.Audience == "orders" && slices.Equal(s.Scopes, []string{"orders.read"}), nil
		},
	})
	if err != nil {
		panic(err)
	}
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {"orders.read"}}
	r := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetBasicAuth("worker", secret)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	fmt.Println(w.Code, w.Header().Get("Cache-Control"))
	// Output: 200 no-store
}
