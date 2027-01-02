package consumer

import ax "github.com/apus-run/authxly"

func registration() ax.Client {
	return ax.Client{ID: "web", Enabled: true, RedirectURIs: []string{callback},
		Scopes: []string{"read", "write"}, Audiences: []string{"api"},
		GrantTypes: []ax.GrantType{ax.GrantTypeAuthorizationCode, ax.GrantTypeRefreshToken, ax.GrantTypeClientCredentials, ax.GrantTypeDeviceCode},
	}
}
