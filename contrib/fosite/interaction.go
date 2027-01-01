package fosite

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/check"
	"github.com/apus-run/authxly/internal/endpoints"
	"github.com/apus-run/authxly/internal/protocol"
	"github.com/apus-run/authxly/internal/ssohttp"
)

// Only redirect errors for previously validated authorization requests.
func (c providerConfig) redirectAccessError(w http.ResponseWriter, r *http.Request, q url.Values, err error) {
	code := "temporarily_unavailable"
	if ax.IsDenied(err) {
		code = "access_denied"
	}
	ssohttp.RedirectError(w, r, q.Get("redirect_uri"), code, q.Get("state"), c.Issuer)
}

func interaction(mux *endpoints.Router, db protocol.Engine, h protocol.Host, c providerConfig) error {
	flow := &ssohttp.Flow{Host: h, Audience: c.Audience, Issuer: func(context.Context) string { return c.Issuer }}
	flow.IssueCode = func(ctx context.Context, a ssohttp.Approval) (string, error) { return c.authorize(ctx, flow, a) }

	mux.HandleFunc(ax.EndpointAuthorize, "GET "+authorizePath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if len(r.URL.RawQuery) > 8192 {
			w.WriteHeader(http.StatusRequestURITooLong)
			return
		}
		q, parseErr := url.ParseQuery(r.URL.RawQuery)
		if parseErr != nil || len(q["client_id"]) != 1 {
			w.WriteHeader(400)
			return
		}
		client, found, err := c.resolveClient(r.Context(), q.Get("client_id"))
		if err != nil {
			w.WriteHeader(503)
			return
		}
		if !found {
			w.WriteHeader(400)
			return
		}
		if q.Has("request_uri") {
			if h.Extensions.PAR == nil || len(q) != 2 || len(q["request_uri"]) != 1 {
				w.WriteHeader(400)
				return
			}
			reqURI := q.Get("request_uri")
			if !strings.HasPrefix(reqURI, ax.PARRequestURIPrefix) {
				w.WriteHeader(400)
				return
			}
			rawQuery, ok, err := db.ConsumeAuthRequest(r.Context(), digest(reqURI), client)
			if err != nil {
				w.WriteHeader(503)
				return
			}
			if !ok {
				w.WriteHeader(400)
				return
			}
			q, parseErr = url.ParseQuery(rawQuery)
			if parseErr != nil {
				w.WriteHeader(400)
				return
			}
			r = r.Clone(r.Context())
			r.URL.RawQuery = rawQuery
		} else if h.Extensions.PAR != nil && h.Extensions.PAR.RequirePAR {
			w.WriteHeader(400)
			return
		} else if q.Has("request") {
			if h.Extensions.JAR == nil || len(q["request"]) != 1 {
				w.WriteHeader(400)
				return
			}
			for k, vals := range q {
				if len(vals) != 1 || (k != "client_id" && k != "request" && k != "response_type") {
					w.WriteHeader(400)
					return
				}
			}
			clientID := q.Get("client_id")
			clientKeys, err := h.Extensions.JAR.ClientKeys(r.Context(), clientID)
			if err != nil {
				w.WriteHeader(503)
				return
			}
			verified, err := ax.VerifyRequestObject(ax.JARVerifyInput{
				RequestObject: q.Get("request"),
				ClientID:      clientID,
				Issuer:        c.Issuer,
				Keys:          clientKeys,
				MaxLifetime:   h.Extensions.JAR.LifetimeLimit(),
				ClockSkew:     h.Extensions.JAR.Skew(),
			})
			if errors.Is(err, check.InvalidTarget) {
				oauthErrorWriter(w)(400, "invalid_target")
				return
			}
			if err != nil {
				w.WriteHeader(400)
				return
			}
			q = verified
			r = r.Clone(r.Context())
			r.URL.RawQuery = q.Encode()
		} else if h.Extensions.JAR != nil && h.Extensions.JAR.RequireJAR {
			w.WriteHeader(400)
			return
		}
		if err := c.validateRegistration(client, q, h.Tokens.Refresh); err != nil {
			if errors.Is(err, check.InvalidTarget) {
				oauthErrorWriter(w)(400, "invalid_target")
				return
			}
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		p, _ := c.protocol(client, q.Get("redirect_uri"), nil)
		ar, err := p.NewAuthorizeRequest(r.Context(), r)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		selected := *flow
		if q.Has("resource") {
			selected.Audience = q.Get("resource")
		}
		_, dest, err := selected.Start(w, r, client, q, ar.GetRequestedAt())
		switch err {
		case nil:
			http.Redirect(w, r, dest, http.StatusSeeOther)
		case ax.ErrInvalid:
			ssohttp.RedirectError(w, r, q.Get("redirect_uri"), "invalid_request", q.Get("state"), c.Issuer)
		case ssohttp.ErrLoginRequired, ssohttp.ErrConsentRequired:
			ssohttp.RedirectError(w, r, q.Get("redirect_uri"), err.Error(), q.Get("state"), c.Issuer)
		default:
			c.redirectAccessError(w, r, q, err)
		}
	})
	return flow.Mount(mux, nil)
}
