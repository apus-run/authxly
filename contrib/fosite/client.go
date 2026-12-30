package fosite

import (
	"context"
	"crypto/rsa"
	"fmt"
	"net/http"
	"net/url"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/check"
)

// Client supplies a static registration to Config. Only the registry keeps its secret.
type Client = ax.StaticClient

// Config identifies one HTTPS issuer and audience. New additionally requires
// a protocol secret of at least 32 bytes and signing keys. NewService uses
// neither. Keep configuration out of logs.
type Config struct {
	Issuer, Secret, Audience string
	Key                      []byte
	VerificationKeys         [][]byte // Additional PKCS#1 DER public keys for overlap.
	kid                      string
	priv                     *rsa.PrivateKey
	serviceOnly              bool
	registry                 ax.ClientRegistry
	// BackChannelLogout advertises support when the host runs logout delivery.
	BackChannelLogout bool
	Clients           []Client
}

func (c Config) resolveClient(ctx context.Context, id string) (ax.Client, bool, error) {
	return (ax.Dependencies{ClientRegistry: c.registry}).ResolveClient(ctx, id)
}

func (c Config) verifyClientSecret(ctx context.Context, cl ax.Client, secret string) error {
	if cl.Public || secret == "" {
		return ax.ErrDenied
	}
	return (ax.Dependencies{ClientRegistry: c.registry}).VerifyClient(ctx, cl.ID, secret)
}

func (c *Config) prepareClients(h *Dependencies) error {
	issuer, err := url.Parse(c.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil || c.Issuer != "https://"+issuer.Host {
		return fmt.Errorf("fosite: issuer must be an HTTPS origin")
	}
	if c.Audience == "" {
		return fmt.Errorf("fosite: missing audience")
	}
	if c.BackChannelLogout && (c.serviceOnly || h.Browser.EndSession == nil) {
		return fmt.Errorf("fosite: BackChannelLogout requires EndSession")
	}
	if len(c.Clients) > 0 {
		if h.ClientRegistry != nil {
			return fmt.Errorf("fosite: choose Clients or ClientRegistry")
		}
		h.ClientRegistry, err = ax.NewStaticClients(c.Clients...)
		if err != nil {
			return fmt.Errorf("fosite: invalid static registration: %w", err)
		}
	}
	if check.Nil(h.ClientRegistry) {
		return fmt.Errorf("fosite: missing ClientRegistry")
	}
	if static, ok := h.ClientRegistry.(*ax.StaticClients); ok && c.serviceOnly && static.HasPublicClients() {
		return fmt.Errorf("fosite: service clients must be confidential")
	}
	c.Clients = nil
	c.registry = h.ClientRegistry
	return nil
}

func (c Config) formClient(r *http.Request, v url.Values) (ax.Client, int, string) {
	if v.Has("client_secret") {
		return ax.Client{}, 401, "invalid_client"
	}
	authHeaders := r.Header.Values("Authorization")
	if len(authHeaders) == 0 {
		if len(v["client_id"]) != 1 || v.Get("client_id") == "" {
			return ax.Client{}, 401, "invalid_client"
		}
		e, found, err := c.resolveClient(r.Context(), v.Get("client_id"))
		if err != nil {
			return ax.Client{}, 503, "temporarily_unavailable"
		}
		if !found || !e.Public {
			return ax.Client{}, 401, "invalid_client"
		}
		return e, 0, ""
	}
	if v.Has("client_id") {
		return ax.Client{}, 401, "invalid_client"
	}
	return c.basicClient(r)
}

func (c Config) basicClient(r *http.Request) (ax.Client, int, string) {
	if len(r.Header.Values("Authorization")) != 1 {
		return ax.Client{}, 401, "invalid_client"
	}
	id, secret, ok := r.BasicAuth()
	if !ok {
		return ax.Client{}, 401, "invalid_client"
	}
	id, e1 := url.QueryUnescape(id)
	secret, e2 := url.QueryUnescape(secret)
	if e1 != nil || e2 != nil {
		return ax.Client{}, 401, "invalid_client"
	}
	e, found, err := c.resolveClient(r.Context(), id)
	if err != nil {
		return ax.Client{}, 503, "temporarily_unavailable"
	}
	if !found {
		return ax.Client{}, 401, "invalid_client"
	}
	if err := c.verifyClientSecret(r.Context(), e, secret); err != nil {
		if ax.IsDenied(err) {
			return ax.Client{}, 401, "invalid_client"
		}
		return ax.Client{}, 503, "temporarily_unavailable"
	}
	return e, 0, ""
}
