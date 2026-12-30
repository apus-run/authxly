package fosite

import (
	"context"
	"crypto/rsa"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"

	ax "github.com/apus-run/authxly"
)

// Client is a registered OAuth 2.0 / OIDC client.
// Confidential clients (Public == false) require a Secret of at least 32 bytes
// unless NewService uses AuthenticateClient. New requires a redirect URI.
// Public clients must leave Secret empty and follow RFC 8252 / RFC 9700
// redirect URI rules.
type Client struct {
	ID, Redirect, Secret string
	Public               bool
	BackChannelLogoutURI string
	Scopes               []string
	redirects            []string
	audiences            []string
}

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
	byID                     map[string]Client
	lookup                   ax.LookupClient
	authClient               ax.ClientAuthenticator
	Clients                  []Client
}

func (c Config) client(id string) (Client, bool) {
	if c.byID != nil {
		v, ok := c.byID[id]
		return v, ok
	}
	for _, v := range c.Clients {
		if v.ID == id {
			return v, true
		}
	}
	return Client{}, false
}

func (c Config) resolveClient(ctx context.Context, id string) (Client, bool, error) {
	if c.lookup != nil {
		v, found, err := c.lookup(ctx, id)
		if err != nil {
			return Client{}, false, err
		}
		if found {
			if !v.Enabled || v.ID != id || len(v.Scopes) == 0 || !slices.Contains(v.Audiences, c.Audience) {
				return Client{}, false, nil
			}
			if c.serviceOnly {
				if v.Public {
					return Client{}, false, nil
				}
				return Client{ID: id, Scopes: slices.Clone(v.Scopes)}, true, nil
			}
			if len(v.RedirectURIs) == 0 {
				return Client{}, false, nil
			}
			return Client{
				ID:                   v.ID,
				Redirect:             v.RedirectURIs[0],
				Public:               v.Public,
				BackChannelLogoutURI: v.BackChannelLogoutURI,
				Scopes:               slices.Clone(v.Scopes),
				redirects:            slices.Clone(v.RedirectURIs),
				audiences:            slices.Clone(v.Audiences),
			}, true, nil
		}
	}
	cl, ok := c.client(id)
	return cl, ok, nil
}

// Static registrations delegate target audiences to Exchange.Allow.
// Dynamic registrations must also list the target in the directory.
func (cl Client) allowsExchange(audience string) bool {
	return !cl.Public && (cl.audiences == nil || slices.Contains(cl.audiences, audience))
}

func (cl Client) allowsScopes(scopes []string) bool {
	for _, scope := range scopes {
		if !slices.Contains(cl.Scopes, scope) {
			return false
		}
	}
	return len(scopes) > 0
}

func (c Config) matchClientRedirect(cl Client, requested string) bool {
	if len(cl.redirects) > 0 {
		for _, u := range cl.redirects {
			if ax.MatchRedirectURI(u, requested, cl.Public) {
				return true
			}
		}
		return false
	}
	return ax.MatchRedirectURI(cl.Redirect, requested, cl.Public)
}

func (c Config) verifyClientSecret(ctx context.Context, cl Client, secret string) error {
	if cl.Public || cl.ID == "" || secret == "" {
		return ax.ErrDenied
	}
	if c.authClient != nil {
		return c.authClient(ctx, cl.ID, secret)
	}
	if subtle.ConstantTimeCompare([]byte(cl.Secret), []byte(secret)) != 1 {
		return ax.ErrDenied
	}
	return nil
}

func (c *Config) prepareClients(h Dependencies) error {
	issuer, err := url.Parse(c.Issuer)
	switch {
	case err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil || c.Issuer != "https://"+issuer.Host:
		return fmt.Errorf("fosite: issuer must be an HTTPS origin")
	case c.Audience == "":
		return fmt.Errorf("fosite: missing audience")
	case len(c.Clients) == 0 && h.LookupClient == nil:
		return fmt.Errorf("fosite: missing clients")
	}
	c.lookup = h.LookupClient
	c.authClient = h.AuthenticateClient
	c.Clients = slices.Clone(c.Clients)
	c.byID = make(map[string]Client, len(c.Clients))
	for i, v := range c.Clients {
		if _, duplicate := c.byID[v.ID]; duplicate || !c.validClient(v) {
			return fmt.Errorf("fosite: invalid Clients[%d] registration", i)
		}
		v.Scopes = slices.Clone(v.Scopes)
		c.Clients[i] = v
		c.byID[v.ID] = v
	}
	return nil
}

func (c Config) validClient(v Client) bool {
	if v.ID == "" || len(v.Scopes) == 0 {
		return false
	}
	if c.serviceOnly && (v.Public || v.BackChannelLogoutURI != "") {
		return false
	}
	if (!c.serviceOnly || v.Redirect != "") && !ax.ValidRedirectURI(v.Redirect, v.Public) {
		return false
	}
	if v.BackChannelLogoutURI != "" && !ax.ValidRedirectURI(v.BackChannelLogoutURI, false) {
		return false
	}
	if v.Public {
		return v.Secret == ""
	}
	return len(v.Secret) >= ax.MinClientSecretBytes || (c.serviceOnly && c.authClient != nil && v.Secret == "")
}

func (c Config) formClient(r *http.Request, v url.Values) (Client, int, string) {
	if v.Has("client_secret") {
		return Client{}, 401, "invalid_client"
	}
	authHeaders := r.Header.Values("Authorization")
	if len(authHeaders) == 0 {
		if len(v["client_id"]) != 1 || v.Get("client_id") == "" {
			return Client{}, 401, "invalid_client"
		}
		e, found, err := c.resolveClient(r.Context(), v.Get("client_id"))
		if err != nil {
			return Client{}, 503, "temporarily_unavailable"
		}
		if !found || !e.Public {
			return Client{}, 401, "invalid_client"
		}
		return e, 0, ""
	}
	if v.Has("client_id") {
		return Client{}, 401, "invalid_client"
	}
	return c.basicClient(r)
}

func (c Config) basicClient(r *http.Request) (Client, int, string) {
	if len(r.Header.Values("Authorization")) != 1 {
		return Client{}, 401, "invalid_client"
	}
	id, secret, ok := r.BasicAuth()
	if !ok {
		return Client{}, 401, "invalid_client"
	}
	id, e1 := url.QueryUnescape(id)
	secret, e2 := url.QueryUnescape(secret)
	if e1 != nil || e2 != nil {
		return Client{}, 401, "invalid_client"
	}
	e, found, err := c.resolveClient(r.Context(), id)
	if err != nil {
		return Client{}, 503, "temporarily_unavailable"
	}
	if !found {
		return Client{}, 401, "invalid_client"
	}
	if err := c.verifyClientSecret(r.Context(), e, secret); err != nil {
		if errors.Is(err, ax.ErrDenied) {
			return Client{}, 401, "invalid_client"
		}
		return Client{}, 503, "temporarily_unavailable"
	}
	return e, 0, ""
}
