package fosite

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/check"
)

// NewService serves client_credentials only. Supply an issuer, audience,
// confidential clients, Store and AllowService. Dynamic clients also require
// AuthenticateClient. ResourceAuth enables introspection and revocation.
// No browser routes, redirects, host sessions or signing keys are required.
func NewService(c Config, h Dependencies) (http.Handler, error) {
	switch {
	case check.Nil(h.Store):
		return nil, fmt.Errorf("fosite: missing Store")
	case h.AllowService == nil:
		return nil, fmt.Errorf("fosite: missing AllowService")
	case h.LookupClient != nil && h.AuthenticateClient == nil:
		return nil, fmt.Errorf("fosite: dynamic service clients require AuthenticateClient")
	case h.Refresh != nil || h.Exchange != nil || h.Device != nil || h.PAR != nil || h.JAR != nil || h.EndSession != nil || h.Consents != nil:
		return nil, fmt.Errorf("fosite: NewService supports only client_credentials")
	}
	c.serviceOnly = true
	if err := c.prepareClients(h); err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	metadata := c.mountOAuth(mux, ax.Ledger{Store: h.Store, Issuer: c.Issuer}, h)
	metadata["response_types_supported"] = []string{}
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		jsonout(w, metadata)
	})
	return mux, nil
}

type serviceRecord struct {
	Version                    int
	Issuer, Audience, ClientID string
	Scopes                     []string
}

func (c Config) issueServiceToken(w http.ResponseWriter, r *http.Request, db ax.Ledger, h Dependencies, v url.Values) {
	reject := oauthErrorWriter(w)
	if v.Has("client_secret") {
		reject(401, "invalid_client")
		return
	}
	entry, status, code := c.basicClient(r)
	if status != 0 {
		reject(status, code)
		return
	}
	for k, vals := range v {
		if len(vals) != 1 || (k != "grant_type" && k != "scope") {
			reject(400, "invalid_request")
			return
		}
	}
	scopes := requestedScopes(v.Get("scope"), entry.Scopes)
	if scopes == nil {
		reject(400, "invalid_scope")
		return
	}
	for _, sc := range scopes {
		switch sc {
		case "openid", "profile", "email":
			reject(400, "invalid_scope")
			return
		}
	}
	if err := c.consumeProof(r, db, h); err != nil {
		rejectGrant(w, err, "invalid_dpop_proof")
		return
	}
	svc := ax.ServiceIdentity{ClientID: entry.ID, Audience: c.Audience, Scopes: scopes}
	if err := h.AllowMachine(r.Context(), svc); err != nil {
		rejectGrant(w, err, "access_denied")
		return
	}
	rec := serviceRecord{
		Version:  1,
		Issuer:   c.Issuer,
		Audience: c.Audience,
		ClientID: entry.ID,
		Scopes:   scopes,
	}
	body, err := json.Marshal(rec)
	if err != nil {
		reject(503, "temporarily_unavailable")
		return
	}
	const ttl = 10 * time.Minute
	tok := random()
	issued, err := db.PublishService(r.Context(), digest(tok), entry.ID, c.Audience, body, ttl)
	if err != nil {
		rejectGrant(w, err, "invalid_grant")
		return
	}
	if !issued {
		reject(400, "invalid_grant")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": tok,
		"token_type":   "Bearer",
		"expires_in":   int64(ttl / time.Second),
		"scope":        strings.Join(scopes, " "),
	})
}
