package fosite

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/check"
	"github.com/apus-run/authxly/internal/protocol"
)

func (c providerConfig) pushAuthRequest(w http.ResponseWriter, r *http.Request, db protocol.Engine, h protocol.Host) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	reject := oauthErrorWriter(w)
	v, err := readOAuthForm(w, r)
	if err != nil || v.Has("request_uri") || v.Has("client_secret") {
		reject(400, "invalid_request")
		return
	}
	// PAR includes authorization parameters, so Basic clients may also
	// supply a matching client_id. Other grants forbid this combination.
	var entry ax.Client
	var status int
	var code string
	if len(r.Header.Values("Authorization")) == 0 {
		entry, status, code = c.formClient(r, v)
	} else {
		entry, status, code = c.basicClient(r)
		if status == 0 && v.Has("client_id") && (len(v["client_id"]) != 1 || v.Get("client_id") != string(entry.ID)) {
			reject(401, "invalid_client")
			return
		}
	}
	if status != 0 {
		reject(status, code)
		return
	}
	if v.Has("request") {
		if h.Extensions.JAR == nil || len(v["request"]) != 1 {
			reject(400, "invalid_request")
			return
		}
		// RFC 9126 §3: only request and client authentication parameters
		// belong outside the JWT. The client ID was checked above.
		for name := range v {
			if name != "request" && name != "client_id" {
				reject(http.StatusBadRequest, "invalid_request")
				return
			}
		}
		clientKeys, err := h.Extensions.JAR.ClientKeys(r.Context(), string(entry.ID))
		if err != nil {
			reject(503, "temporarily_unavailable")
			return
		}
		verified, err := ax.VerifyRequestObject(ax.JARVerifyInput{
			RequestObject: v.Get("request"),
			ClientID:      string(entry.ID),
			Issuer:        c.Issuer,
			Keys:          clientKeys,
			MaxLifetime:   h.Extensions.JAR.LifetimeLimit(),
			ClockSkew:     h.Extensions.JAR.Skew(),
		})
		if err != nil {
			if errors.Is(err, check.InvalidTarget) {
				reject(400, "invalid_target")
				return
			}
			reject(400, "invalid_request_object")
			return
		}
		v = verified
	} else if h.Extensions.JAR != nil && h.Extensions.JAR.RequireJAR {
		reject(400, "invalid_request")
		return
	}
	v.Set("client_id", string(entry.ID))
	if err := c.validateRegistration(entry, v, h.Tokens.Refresh); err != nil {
		if errors.Is(err, check.InvalidTarget) {
			reject(400, "invalid_target")
			return
		}
		rejectGrant(w, err, "invalid_request")
		return
	}
	reqURI := ax.PARRequestURIPrefix + random()
	if _, err := db.PushAuthRequest(r.Context(), digest(reqURI), entry, v.Encode(), h.Extensions.PAR.Lifetime()); err != nil {
		rejectGrant(w, err, "invalid_request")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"request_uri": reqURI,
		"expires_in":  int64(h.Extensions.PAR.Lifetime() / time.Second),
	})
}
