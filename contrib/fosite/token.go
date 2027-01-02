package fosite

import (
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/protocol"
)

// tokenHandler builds discovery metadata and dispatch together, once per issuer.
func (c providerConfig) tokenHandler(db protocol.Engine, h protocol.Host) ([]string, http.HandlerFunc) {
	type grantHandler func(http.ResponseWriter, *http.Request, protocol.Engine, protocol.Host, url.Values)
	var names []string
	grants := make(map[string]grantHandler)
	add := func(name string, handle grantHandler) {
		names = append(names, name)
		grants[name] = handle
	}
	if !c.serviceOnly {
		add(ax.GrantTypeAuthorizationCode, c.redeem)
	}
	if h.Tokens.Refresh != nil {
		add(ax.GrantTypeRefreshToken, c.rotateRefresh)
	}
	if h.Tokens.AllowService != nil {
		add(ax.GrantTypeClientCredentials, c.issueServiceToken)
	}
	if h.Extensions.Device != nil {
		add(ax.GrantTypeDeviceCode, c.pollDevice)
	}
	if h.Extensions.Exchange != nil {
		add(ax.GrantTypeTokenExchange, c.exchangeToken)
	}

	return names, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		reject := oauthErrorWriter(w)
		if h.Extensions.DPoP != nil {
			proofs := r.Header.Values("DPoP")
			if len(proofs) > 1 || (len(proofs) == 0 && h.Extensions.DPoP.RequireDPoP) {
				reject(400, "invalid_dpop_proof")
				return
			}
		}
		v, err := readOAuthForm(w, r)
		if err != nil || len(v["grant_type"]) != 1 {
			reject(400, "invalid_request")
			return
		}
		handle := grants[v.Get("grant_type")]
		if handle == nil {
			reject(400, "unsupported_grant_type")
			return
		}
		handle(w, r, db, h, v)
	}
}

// Record a proof only after the grant handler has authenticated the client.
// Header cardinality and required-proof checks are shared by tokenHandler.
func (c providerConfig) consumeProof(r *http.Request, db protocol.Engine, h protocol.Host) error {
	if h.Extensions.DPoP == nil || len(r.Header.Values("DPoP")) == 0 {
		return nil
	}
	_, err := db.ConsumeDPoP(r.Context(), ax.DPoPVerifyInput{
		Proof:     r.Header.Get("DPoP"),
		Method:    r.Method,
		URI:       c.Issuer + tokenPath,
		MaxAge:    h.Extensions.DPoP.ProofMaxAge(),
		ClockSkew: h.Extensions.DPoP.Skew(),
	})
	return err
}

// A failed commit can wrap ErrDenied even when the write took effect.
func rejectGrant(w http.ResponseWriter, err error, denial string) {
	reject := oauthErrorWriter(w)
	if !ax.IsDenied(err) {
		reject(503, "temporarily_unavailable")
		return
	}
	reject(400, denial)
}

// An explicit scope must be a non-empty, duplicate-free subset.
func requestedScopes(raw string, allowed []string) []string {
	scopes := strings.Split(raw, " ")
	seen := make(map[string]bool, len(scopes))
	for _, sc := range scopes {
		if sc == "" || seen[sc] || !slices.Contains(allowed, sc) {
			return nil
		}
		seen[sc] = true
	}
	return scopes
}

// Read only the bounded request body. Never merge query parameters or
// accept form values cached by middleware before the size check.
func readOAuthForm(w http.ResponseWriter, r *http.Request) (url.Values, error) {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/x-www-form-urlencoded" || r.URL.RawQuery != "" {
		return nil, ax.ErrDenied
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	if err != nil {
		return nil, err
	}
	return url.ParseQuery(string(body))
}

func oauthErrorWriter(w http.ResponseWriter) func(int, string) {
	return func(status int, code string) {
		w.Header().Set("Content-Type", "application/json")
		if status == 401 {
			w.Header().Set("WWW-Authenticate", `Basic realm="authxly"`)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"error":"`+code+`"}`)
	}
}
