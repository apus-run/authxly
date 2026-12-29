package fosite

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	ax "github.com/apus-run/authxly"
)

func (c Config) pushAuthRequest(w http.ResponseWriter, r *http.Request, db ax.Ledger, h Dependencies) {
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
	var entry Client
	var status int
	var code string
	if len(r.Header.Values("Authorization")) == 0 {
		entry, status, code = c.formClient(r, v)
	} else {
		entry, status, code = c.basicClient(r)
		if status == 0 && v.Has("client_id") && (len(v["client_id"]) != 1 || v.Get("client_id") != entry.ID) {
			reject(401, "invalid_client")
			return
		}
	}
	if status != 0 {
		reject(status, code)
		return
	}
	if v.Has("request") {
		if h.JAR == nil || len(v["request"]) != 1 {
			reject(400, "invalid_request")
			return
		}
		clientKeys, err := h.JAR.ClientKeys(r.Context(), entry.ID)
		if err != nil {
			reject(503, "temporarily_unavailable")
			return
		}
		verified, err := ax.VerifyRequestObject(ax.JARVerifyInput{
			RequestObject: v.Get("request"),
			ClientID:      entry.ID,
			Issuer:        c.Issuer,
			Keys:          clientKeys,
			MaxLifetime:   h.JAR.LifetimeLimit(),
			ClockSkew:     h.JAR.Skew(),
		})
		if err != nil {
			reject(400, "invalid_request_object")
			return
		}
		v = verified
	} else if h.JAR != nil && h.JAR.RequireJAR {
		reject(400, "invalid_request")
		return
	}
	v.Set("client_id", entry.ID)
	if !c.registered(r.Context(), v) {
		reject(400, "invalid_request")
		return
	}
	reqURI := ax.PARRequestURIPrefix + random()
	if _, err := db.PushAuthRequest(r.Context(), digest(reqURI), entry.ID, v.Encode(), h.PAR.Lifetime()); err != nil {
		if errors.Is(err, ax.ErrDenied) {
			reject(400, "invalid_request")
			return
		}
		reject(503, "temporarily_unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"request_uri": reqURI,
		"expires_in":  int64(h.PAR.Lifetime() / time.Second),
	})
}
