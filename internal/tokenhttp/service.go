// Package tokenhttp contains the shared confidential-client token endpoints.
package tokenhttp

import (
	"context"
	"encoding/json"
	"errors"
	ax "github.com/apus-run/authxly"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Service struct {
	Host          ax.Dependencies
	Issuer        func(*http.Request) string
	Client        func(context.Context, string, string) error
	PublicClient  func(context.Context, string) error
	Resolve       func(string) (key, subject string)
	Decode        func([]byte) (ax.Access, error)
	DecodeService func([]byte) (ax.ServiceIdentity, error)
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
					audience, err = s.Host.ResourceAuth(c, id, secret)
					if err == nil && audience == "" {
						err = ax.ErrDenied
					}
				}
			}
			if err != nil {
				if !errors.Is(err, ax.ErrDenied) {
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
				if !errors.Is(err, ax.ErrDenied) {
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
		ledger := ax.Ledger{Store: s.Host.Store, Issuer: issuer}
		if revoke {
			if key != "" {
				var decodeErr error
				e = ledger.RevokeToken(c, key, func(b []byte) bool {
					a, err := s.Decode(b)
					decodeErr = err
					return err == nil && a.ClientID == id && (sub == "" || sub == a.Subject)
				})
				if e != nil || (decodeErr != nil && !errors.Is(decodeErr, ax.ErrDenied)) {
					down()
					return
				}
				if s.DecodeService != nil {
					var svcErr error
					e = ledger.RevokeServiceToken(c, key, func(b []byte) bool {
						svc, err := s.DecodeService(b)
						svcErr = err
						return err == nil && svc.ClientID == id
					})
					if e != nil || (svcErr != nil && !errors.Is(svcErr, ax.ErrDenied)) {
						down()
						return
					}
				}
				var refErr error
				e = ledger.RevokeRefreshToken(c, key, func(b []byte) bool {
					a, err := s.Decode(b)
					refErr = err
					return err == nil && a.ClientID == id && (sub == "" || sub == a.Subject)
				})
				if e != nil || (refErr != nil && !errors.Is(refErr, ax.ErrDenied)) {
					down()
					return
				}
			}
			w.Header().Del("Content-Type")
			w.WriteHeader(200)
			return
		}
		inactive := func() { write(map[string]bool{"active": false}) }
		if key == "" {
			inactive()
			return
		}
		ref, data, until, offlineSurvives, e := ledger.InspectAccessToken(c, key)
		if e != nil {
			down()
			return
		}
		if data == nil && s.DecodeService != nil {
			sdata, suntil, se := ledger.InspectServiceToken(c, key)
			if se != nil {
				down()
				return
			}
			if sdata != nil {
				svc, se := s.DecodeService(sdata)
				if se != nil {
					if errors.Is(se, ax.ErrDenied) {
						inactive()
						return
					}
					down()
					return
				}
				if audience != svc.Audience {
					inactive()
					return
				}
				if se = s.Host.AllowMachine(c, svc); se != nil {
					if errors.Is(se, ax.ErrDenied) {
						inactive()
						return
					}
					down()
					return
				}
				if time.Now().Unix() >= suntil.Unix() {
					inactive()
					return
				}
				write(map[string]any{
					"active":     true,
					"iss":        s.Issuer(r),
					"client_id":  svc.ClientID,
					"aud":        svc.Audience,
					"scope":      strings.Join(svc.Scopes, " "),
					"exp":        suntil.Unix(),
					"token_type": "Bearer",
				})
				return
			}
		}
		if data == nil {
			rg, runtil, re := ledger.InspectRefreshToken(c, key)
			if re != nil {
				down()
				return
			}
			if rg.FamilyID == "" {
				inactive()
				return
			}
			a, re := s.Decode(rg.Payload)
			if re == nil && (audience != a.Audience || sub != "" && sub != a.Subject) {
				inactive()
				return
			}
			if re == nil {
				re = s.Host.BoundRefresh(c, rg.SessionRef, a, rg.Offline)
			}
			if errors.Is(re, ax.ErrDenied) {
				inactive()
				return
			}
			if re != nil {
				down()
				return
			}
			if time.Now().Unix() >= runtil.Unix() {
				inactive()
				return
			}
			write(map[string]any{"active": true, "iss": s.Issuer(r), "sub": a.Subject, "client_id": a.ClientID, "aud": a.Audience, "scope": strings.Join(a.Scopes, " "), "exp": runtil.Unix(), "token_type": "refresh_token"})
			return
		}
		a, e := s.Decode(data)
		if e == nil && (audience != a.Audience || sub != "" && sub != a.Subject) {
			inactive()
			return
		}
		if e == nil {
			e = s.Host.BoundRefresh(c, ref, a, offlineSurvives)
		}
		if errors.Is(e, ax.ErrDenied) {
			inactive()
			return
		}
		if e != nil {
			down()
			return
		}
		if time.Now().Unix() >= until.Unix() {
			inactive()
			return
		}
		write(map[string]any{"active": true, "iss": s.Issuer(r), "sub": a.Subject, "client_id": a.ClientID, "aud": a.Audience, "scope": strings.Join(a.Scopes, " "), "exp": until.Unix(), "token_type": "Bearer"})
	}
}
