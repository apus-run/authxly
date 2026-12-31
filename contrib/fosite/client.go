package fosite

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/check"
	"github.com/apus-run/authxly/internal/protocol"
)

// Config contains only the HTTP binding and Fosite-specific settings.
// Credentials, registration and signing keys come from the same Authority.
type Config struct {
	Secret            string
	Browser           ax.Browser
	BackChannelLogout bool
	Device            *ax.DeviceConfig
	Exchange          *ax.ExchangeConfig
	PAR               *ax.PARConfig
	JAR               *ax.JARConfig
	DPoP              *ax.DPoPConfig
}

type providerConfig struct {
	Issuer, Secret, Audience string
	BackChannelLogout        bool
	serviceOnly              bool
	host                     protocol.Host
}

func cloneOption[T any](v *T) *T {
	if v == nil {
		return nil
	}
	c := *v
	return &c
}

func bind(a *ax.Authority, cfg Config) (providerConfig, protocol.Host, error) {
	h, err := protocol.Bind(a, cfg.Browser)
	if err != nil {
		return providerConfig{}, protocol.Host{}, err
	}
	h.Extensions = protocol.Extensions{
		Device:   cloneOption(cfg.Device),
		PAR:      cloneOption(cfg.PAR),
		JAR:      cloneOption(cfg.JAR),
		DPoP:     cloneOption(cfg.DPoP),
		Exchange: cloneOption(cfg.Exchange),
	}
	c := providerConfig{Issuer: h.Issuer, Audience: h.Audience, Secret: cfg.Secret, BackChannelLogout: cfg.BackChannelLogout}
	err = c.prepareClients(&h)
	return c, h, err
}

func (c providerConfig) resolveClient(ctx context.Context, id string) (ax.Client, bool, error) {
	return c.host.ResolveClient(ctx, id)
}

func (c providerConfig) verifyClientSecret(ctx context.Context, cl ax.Client, secret string) error {
	if cl.Public || secret == "" {
		return ax.ErrDenied
	}
	return c.host.VerifyClient(ctx, string(cl.ID), secret)
}

func (c *providerConfig) prepareClients(h *protocol.Host) error {
	_, err := ax.ParseIssuer(c.Issuer)
	if err != nil {
		return fmt.Errorf("fosite: invalid HTTPS issuer: %w", err)
	}
	if c.Audience == "" {
		return fmt.Errorf("fosite: missing audience: %w", ax.ErrInvalid)
	}
	if c.BackChannelLogout && (c.serviceOnly || h.Browser.EndSession == nil) {
		return fmt.Errorf("fosite: BackChannelLogout requires EndSession: %w", ax.ErrInvalid)
	}
	h.BindDirectory()
	if check.Nil(h.ClientRegistry) {
		return fmt.Errorf("fosite: missing ClientRegistry: %w", ax.ErrInvalid)
	}
	if static, ok := h.ClientRegistry.(*ax.StaticClients); ok && c.serviceOnly && static.HasPublicClients() {
		return fmt.Errorf("fosite: service clients must be confidential: %w", ax.ErrInvalid)
	}

	c.host = *h
	return nil
}

func (c providerConfig) formClient(r *http.Request, v url.Values) (ax.Client, int, string) {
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

func (c providerConfig) basicClient(r *http.Request) (ax.Client, int, string) {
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
