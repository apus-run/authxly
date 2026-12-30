package authxly

import (
	"cmp"
	"context"
	"crypto/subtle"
	"errors"
	"slices"
	"strings"

	"github.com/apus-run/authxly/internal/check"
)

type ClientID string
type GrantID string
type SubjectID string
type SessionRef string
type FamilyID string
type GrantType string

const (
	GrantTypeAuthorizationCode = "authorization_code"
	GrantTypeRefreshToken      = "refresh_token"
	GrantTypeClientCredentials = "client_credentials"
)

// Client is a versioned registration without credentials. Public selects
// unauthenticated clients. Confidential clients use client_secret_basic.
type Client struct {
	ID, Revision string
	// SecurityEpoch changes on revocation, disable or client type change.
	// SaveClient manages it locally. External registries may omit it to use Revision.
	SecurityEpoch                    string
	Enabled, Public                  bool
	GrantTypes                       []GrantType
	RedirectURIs, LogoutRedirectURIs []string
	BackChannelLogoutURI             string
	Scopes, Audiences                []string
}

// ClientView is the previous name of Client.
type ClientView = Client

// ClientRegistry is the single source of registration and credential decisions.
// Client returns ErrNotFound for an absent client. Every change needs a new revision.
type ClientRegistry interface {
	Client(context.Context, ClientID) (Client, error)
	VerifySecret(context.Context, ClientID, string) error
}

func (v Client) epoch() string { return cmp.Or(v.SecurityEpoch, v.Revision) }

// A pre-epoch credential stays bound to its original registration.
func (v Client) acceptsEpoch(epoch, revision string) bool {
	return v.epoch() != "" && v.epoch() == cmp.Or(epoch, revision)
}

func (v Client) clone() Client {
	v.RedirectURIs = slices.Clone(v.RedirectURIs)
	v.LogoutRedirectURIs = slices.Clone(v.LogoutRedirectURIs)
	v.Scopes = slices.Clone(v.Scopes)
	v.Audiences = slices.Clone(v.Audiences)
	v.GrantTypes = slices.Clone(v.GrantTypes)
	return v
}

func (v Client) valid() bool {
	if v.ID == "" || len(v.GrantTypes) == 0 || len(v.Audiences) == 0 || len(v.Scopes) == 0 {
		return false
	}
	for i, k := range v.GrantTypes {
		if slices.Contains(v.GrantTypes[:i], k) {
			return false
		}
		switch k {
		case GrantTypeAuthorizationCode:
			if len(v.RedirectURIs) == 0 {
				return false
			}
		case GrantTypeRefreshToken:
			if !slices.Contains(v.GrantTypes, GrantTypeAuthorizationCode) {
				return false
			}
		case GrantTypeClientCredentials, GrantTypeTokenExchange:
			if v.Public {
				return false
			}
		case GrantTypeDeviceCode:
		default:
			return false
		}
	}
	if len(v.RedirectURIs) == 0 && (len(v.LogoutRedirectURIs) > 0 || v.BackChannelLogoutURI != "") {
		return false
	}
	if v.BackChannelLogoutURI != "" && !ValidRedirectURI(v.BackChannelLogoutURI, false) {
		return false
	}
	for _, u := range v.RedirectURIs {
		if !ValidRedirectURI(u, v.Public) {
			return false
		}
	}
	for _, u := range v.LogoutRedirectURIs {
		if !ValidRedirectURI(u, false) {
			return false
		}
	}
	for _, scope := range v.Scopes {
		if !validScope(scope) {
			return false
		}
	}
	for _, aud := range v.Audiences {
		if strings.TrimSpace(aud) == "" {
			return false
		}
	}
	return true
}

// Allows checks the grant type, target and complete requested scope set.
func (v Client) Allows(kind GrantType, audience string, scopes []string) bool {
	return v.Enabled && slices.Contains(v.GrantTypes, kind) && slices.Contains(v.Audiences, audience) && scopeSubset(scopes, v.Scopes)
}

func scopeSubset(scopes, allowed []string) bool {
	if len(scopes) == 0 || len(scopes) > len(allowed) {
		return false
	}
	for i, s := range scopes {
		if !validScope(s) || !slices.Contains(allowed, s) || slices.Contains(scopes[:i], s) {
			return false
		}
	}
	return true
}

// StaticClient is constructor input only. Secrets are never returned by Client.
type StaticClient struct {
	Client
	Secret string
}

// StaticClients is an immutable directory shared by the two adapters.
type StaticClients struct{ entries map[ClientID]StaticClient }

// HasPublicClients lets adapters reject unsupported authentication methods at setup.
func (r *StaticClients) HasPublicClients() bool {
	for _, v := range r.entries {
		if v.Public {
			return true
		}
	}
	return false
}

// NewStaticClients rejects empty grant lists, duplicate IDs and invalid credentials.
func NewStaticClients(entries ...StaticClient) (*StaticClients, error) {
	if len(entries) == 0 {
		return nil, ErrDenied
	}
	r := make(map[ClientID]StaticClient, len(entries))
	for _, v := range entries {
		id := ClientID(v.ID)
		if _, dup := r[id]; dup {
			return nil, ErrDuplicate
		}
		if !v.valid() || v.Revision == "" || v.Public && v.Secret != "" || !v.Public && len(v.Secret) < MinClientSecretBytes {
			return nil, ErrDenied
		}
		v.Client = v.Client.clone()
		r[id] = v
	}
	return &StaticClients{entries: r}, nil
}

func (r *StaticClients) Client(ctx context.Context, id ClientID) (Client, error) {
	if err := ctx.Err(); err != nil {
		return Client{}, err
	}
	v, ok := r.entries[id]
	if !ok {
		return Client{}, ErrNotFound
	}
	return v.Client.clone(), nil
}

func (r *StaticClients) VerifySecret(ctx context.Context, id ClientID, secret string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	v, ok := r.entries[id]
	if !ok || !v.Enabled || v.Public || subtle.ConstantTimeCompare([]byte(v.Secret), []byte(secret)) != 1 {
		return ErrDenied
	}
	return nil
}

func (l Ledger) Client(ctx context.Context, id ClientID) (Client, error) {
	v, found, err := l.LookupClient(ctx, string(id))
	if err == nil && !found {
		err = ErrNotFound
	}
	return v, err
}

func (l Ledger) VerifySecret(ctx context.Context, id ClientID, secret string) error {
	return l.VerifyClientSecret(ctx, string(id), secret)
}

// ResolveClient validates registry output before it reaches either protocol engine.
func (h Dependencies) ResolveClient(ctx context.Context, id string) (Client, bool, error) {
	return resolveClient(ctx, h.ClientRegistry, id)
}

func resolveClient(ctx context.Context, registry ClientRegistry, id string) (Client, bool, error) {
	if err := ctx.Err(); err != nil {
		return Client{}, false, err
	}
	if check.Nil(registry) || id == "" {
		return Client{}, false, nil
	}
	v, err := registry.Client(ctx, ClientID(id))
	if errors.Is(err, ErrCommitUnknown) {
		return Client{}, false, err
	}
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrDenied) {
		return Client{}, false, nil
	}
	if err != nil {
		return Client{}, false, err
	}
	if v.ID != id || v.Enabled && (v.Revision == "" || !v.valid()) {
		return Client{}, false, errors.New("authxly: invalid client registry response")
	}
	if !v.Enabled {
		return Client{}, false, nil
	}
	return v.clone(), true, nil
}

func (h Dependencies) VerifyClient(ctx context.Context, id, secret string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if check.Nil(h.ClientRegistry) || id == "" || secret == "" {
		return ErrDenied
	}
	err := h.ClientRegistry.VerifySecret(ctx, ClientID(id), secret)
	if errors.Is(err, ErrNotFound) && !errors.Is(err, ErrCommitUnknown) {
		return ErrDenied
	}
	return err
}
