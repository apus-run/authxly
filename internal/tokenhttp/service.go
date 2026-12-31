// Package tokenhttp contains the shared confidential-client token endpoints.
package tokenhttp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/internal/protocol"
)

type Service struct {
	Host         protocol.Host
	Issuer       func(*http.Request) string
	Client       func(context.Context, string, string) error
	PublicClient func(context.Context, string) error
	Resolve      func(string) (key, subject string)
	ServiceOnly  bool
}

func (s Service) Handler(revoke bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		write := func(v any) { _ = json.NewEncoder(w).Encode(v) }
		fail := func(n int, code string) { w.WriteHeader(n); write(map[string]string{"error": code}) }
		bad := func() { fail(400, "invalid_request") }
		down := func() { fail(503, "temporarily_unavailable") }
		if r.Method != "POST" {
			w.Header().Set("Allow", "POST")
			fail(405, "invalid_request")
			return
		}
		c := r.Context()
		authHeaders := r.Header.Values("Authorization")
		usePublic := revoke && len(authHeaders) == 0 && s.PublicClient != nil
		var id, audience string
		if !usePublic {
			var secret string
			var ok bool
			id, secret, ok = r.BasicAuth()
			var e1, e2 error
			id, e1 = url.QueryUnescape(id)
			secret, e2 = url.QueryUnescape(secret)
			err := ax.ErrDenied
			if ok && len(authHeaders) == 1 && e1 == nil && e2 == nil && id != "" && secret != "" {
				if revoke {
					err = s.Client(c, id, secret)
				} else {
					audience, err = s.Host.Tokens.ResourceAuth(c, id, secret)
					if err == nil && audience == "" {
						err = ax.ErrDenied
					}
				}
			}
			if err != nil {
				if !ax.IsDenied(err) {
					down()
					return
				}
				w.Header().Set("WWW-Authenticate", `Basic realm="authxly"`)
				fail(401, "invalid_client")
				return
			}
		}
		mt, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if e != nil || mt != "application/x-www-form-urlencoded" || r.URL.RawQuery != "" {
			bad()
			return
		}
		b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 16384))
		if e != nil {
			var maxErr *http.MaxBytesError
			if errors.As(e, &maxErr) {
				fail(413, "invalid_request")
				return
			}
			bad()
			return
		}
		f, e := url.ParseQuery(string(b))
		if e != nil || f.Get("token") == "" {
			bad()
			return
		}
		for k, v := range f {
			if len(v) != 1 {
				bad()
				return
			}
			switch k {
			case "token", "token_type_hint":
			case "client_id":
				if !usePublic {
					bad()
					return
				}
			default:
				bad()
				return
			}
		}
		if usePublic {
			id = f.Get("client_id")
			err := ax.ErrDenied
			if id != "" {
				err = s.PublicClient(c, id)
			}
			if err != nil {
				if !ax.IsDenied(err) {
					down()
					return
				}
				fail(401, "invalid_client")
				return
			}
		}
		key, sub := s.Resolve(f.Get("token"))
		var issuer string
		if s.Issuer != nil {
			issuer = s.Issuer(r)
		}
		book := ledger.Ledger{Store: s.Host.Store, Issuer: issuer, Registry: s.Host.ClientRegistry}
		if revoke {
			owns := func(g ax.Grant) bool {
				return g.Issuer == issuer && string(g.ClientID) == id && (sub == "" || sub == string(g.Subject))
			}
			if key != "" && !s.ServiceOnly {
				e = book.RevokeToken(c, key, owns)
			}
			if e == nil && key != "" && s.Host.Tokens.AllowService != nil {
				e = book.RevokeServiceToken(c, key, ax.ClientID(id))
			}
			if e == nil && key != "" && s.Host.Tokens.Refresh != nil {
				e = book.RevokeRefreshToken(c, key, owns)
			}
			if e != nil {
				down()
				return
			}
			w.Header().Del("Content-Type")
			w.WriteHeader(http.StatusOK)
			return
		}
		inactive := func() { write(map[string]bool{"active": false}) }
		if key == "" {
			inactive()
			return
		}
		var token ledger.AccessToken
		if !s.ServiceOnly {
			token, e = book.InspectAccessToken(c, key)
		}
		if e != nil {
			down()
			return
		}
		if token.ID == "" && s.Host.Tokens.AllowService != nil {
			svc, expiry, err := book.InspectServiceToken(c, key)
			if err != nil {
				down()
				return
			}
			if svc.ClientID != "" {
				if svc.Audience != audience || time.Now().Unix() >= expiry.Unix() {
					inactive()
					return
				}
				if err = s.Host.AllowMachine(c, svc); err != nil {
					if ax.IsDenied(err) {
						inactive()
					} else {
						down()
					}
					return
				}
				write(map[string]any{"active": true, "iss": issuer, "client_id": svc.ClientID, "aud": svc.Audience, "scope": strings.Join(svc.Scopes, " "), "exp": expiry.Unix(), "token_type": "Bearer"})
				return
			}
		}
		kind := "Bearer"
		if token.ID == "" && s.Host.Tokens.Refresh != nil && !s.ServiceOnly {
			rg, until, err := book.InspectRefreshToken(c, key)
			if err != nil {
				down()
				return
			}
			token = ledger.AccessToken{Grant: rg.Grant, Scopes: rg.Scopes, Expires: until}
			kind = "refresh_token"
		}
		a := token.Access()
		if token.ID == "" || a.Audience != audience || sub != "" && sub != string(a.Subject) || time.Now().Unix() >= token.Expires.Unix() {
			inactive()
			return
		}
		if err := s.Host.BoundRefresh(c, string(token.SessionRef), a, token.OfflineSurvivesLogout); err != nil {
			if ax.IsDenied(err) {
				inactive()
			} else {
				down()
			}
			return
		}
		out := map[string]any{"active": true, "iss": issuer, "sub": a.Subject, "client_id": a.ClientID, "aud": a.Audience, "scope": strings.Join(a.Scopes, " "), "exp": token.Expires.Unix(), "token_type": kind}
		if token.Act != nil {
			out["act"] = token.Act
		}
		write(out)
	}
}
