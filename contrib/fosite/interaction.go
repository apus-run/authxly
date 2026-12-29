package fosite

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ssohttp"
)

// An absent login may start an interaction. An unavailable identity source must not.
func loginUnavailable(err error) bool {
	return err != nil && !errors.Is(err, ax.ErrDenied) && !errors.Is(err, http.ErrNoCookie)
}

func interaction(mux *http.ServeMux, db ax.Ledger, h Dependencies, c Config) {
	mux.HandleFunc("GET "+authorizePath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if len(r.URL.RawQuery) > 8192 {
			w.WriteHeader(http.StatusRequestURITooLong)
			return
		}
		q, parseErr := url.ParseQuery(r.URL.RawQuery)
		if parseErr != nil {
			w.WriteHeader(400)
			return
		}
		if q.Has("request_uri") {
			if h.PAR == nil || len(q) != 2 || len(q["client_id"]) != 1 || len(q["request_uri"]) != 1 {
				w.WriteHeader(400)
				return
			}
			reqURI := q.Get("request_uri")
			clientID := q.Get("client_id")
			if clientID == "" || !strings.HasPrefix(reqURI, ax.PARRequestURIPrefix) {
				w.WriteHeader(400)
				return
			}
			rawQuery, ok, err := db.ConsumeAuthRequest(r.Context(), digest(reqURI), clientID)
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
		} else if h.PAR != nil && h.PAR.RequirePAR {
			w.WriteHeader(400)
			return
		} else if q.Has("request") {
			if h.JAR == nil || len(q["client_id"]) != 1 || len(q["request"]) != 1 {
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
			clientKeys, err := h.JAR.ClientKeys(r.Context(), clientID)
			if err != nil {
				w.WriteHeader(503)
				return
			}
			verified, err := ax.VerifyRequestObject(ax.JARVerifyInput{
				RequestObject: q.Get("request"),
				ClientID:      clientID,
				Issuer:        c.Issuer,
				Keys:          clientKeys,
				MaxLifetime:   h.JAR.LifetimeLimit(),
				ClockSkew:     h.JAR.Skew(),
			})
			if err != nil {
				w.WriteHeader(400)
				return
			}
			q = verified
			r = r.Clone(r.Context())
			r.URL.RawQuery = q.Encode()
		} else if h.JAR != nil && h.JAR.RequireJAR {
			w.WriteHeader(400)
			return
		}
		if !c.registered(r.Context(), q) {
			w.WriteHeader(400)
			return
		}
		force, promptConsent, none, pErr := ssohttp.ParsePrompt(q.Get("prompt"))
		maxAge, mErr := ssohttp.ParseMaxAge(q.Get("max_age"))
		if pErr != nil || mErr != nil {
			ssohttp.RedirectError(w, r, q.Get("redirect_uri"), "invalid_request", q.Get("state"), c.Issuer)
			return
		}
		p, _ := c.protocol(r.Context(), q.Get("client_id"), q.Get("redirect_uri"))
		ar, err := p.NewAuthorizeRequest(r.Context(), r)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		browserHash := ssohttp.EnsureBrowserCookie(w, r)
		id, err := h.Login.Current(r)
		if loginUnavailable(err) {
			ssohttp.RedirectError(w, r, q.Get("redirect_uri"), "temporarily_unavailable", q.Get("state"), c.Issuer)
			return
		}
		authenticated := err == nil && id.SatisfiesAuth("", force, maxAge, time.Now())

		if none {
			if !authenticated {
				ssohttp.RedirectError(w, r, q.Get("redirect_uri"), "login_required", q.Get("state"), c.Issuer)
				return
			}
			if err := h.Bound(r.Context(), id.SessionRef, ax.Access{Subject: id.Subject, ClientID: ar.GetClient().GetID(), Audience: c.Audience, Scopes: ar.GetRequestedScopes()}); err != nil {
				if errors.Is(err, ax.ErrDenied) {
					ssohttp.RedirectError(w, r, q.Get("redirect_uri"), "access_denied", q.Get("state"), c.Issuer)
					return
				}
				ssohttp.RedirectError(w, r, q.Get("redirect_uri"), "temporarily_unavailable", q.Get("state"), c.Issuer)
				return
			}
			remembered, err := c.hasRememberedConsent(r.Context(), db, h, id.Subject, ar.GetClient().GetID(), ar.GetRequestedScopes())
			if err != nil {
				ssohttp.RedirectError(w, r, q.Get("redirect_uri"), "temporarily_unavailable", q.Get("state"), c.Issuer)
				return
			}
			if remembered {
				c.authorize(db, h, w, r, "", "", "", false, ar.GetRequestedAt(), id)
				return
			}
			ssohttp.RedirectError(w, r, q.Get("redirect_uri"), "consent_required", q.Get("state"), c.Issuer)
			return
		}

		if !authenticated {
			if h.BeginLogin == nil {
				w.WriteHeader(401)
				return
			}
			handle := random()
			needForce := force || (maxAge != nil && *maxAge == 0)
			if err := db.BeginLogin(r.Context(), digest(handle), browserHash, q.Get("client_id"), q.Encode(), needForce, maxAge, ar.GetRequestedAt()); err != nil {
				w.WriteHeader(503)
				return
			}
			h.BeginLogin(w, r, ax.LoginRequest{InteractionID: handle, ClientID: q.Get("client_id"), Force: needForce, MaxAge: maxAge})
			return
		}

		if err := h.Bound(r.Context(), id.SessionRef, ax.Access{Subject: id.Subject, ClientID: ar.GetClient().GetID(), Audience: c.Audience, Scopes: ar.GetRequestedScopes()}); err != nil {
			if errors.Is(err, ax.ErrDenied) {
				ssohttp.RedirectError(w, r, q.Get("redirect_uri"), "access_denied", q.Get("state"), c.Issuer)
				return
			}
			ssohttp.RedirectError(w, r, q.Get("redirect_uri"), "temporarily_unavailable", q.Get("state"), c.Issuer)
			return
		}
		if !promptConsent && h.Consents != nil {
			remembered, err := c.hasRememberedConsent(r.Context(), db, h, id.Subject, ar.GetClient().GetID(), ar.GetRequestedScopes())
			if err != nil {
				ssohttp.RedirectError(w, r, q.Get("redirect_uri"), "temporarily_unavailable", q.Get("state"), c.Issuer)
				return
			}
			if remembered {
				c.authorize(db, h, w, r, "", "", "", false, ar.GetRequestedAt(), id)
				return
			}
		}
		handle, csrf := random(), random()
		err = db.BeginAccess(r.Context(), digest(handle), id.SessionRef, browserProof(c, id, csrf, browserHash), q.Encode(), ar.GetRequestedAt(), ax.Access{Subject: id.Subject, ClientID: q.Get("client_id"), Audience: c.Audience, Scopes: ar.GetRequestedScopes()}, q.Get("redirect_uri"))
		if errors.Is(err, ax.ErrDenied) {
			w.WriteHeader(403)
			return
		}
		if err != nil {
			w.WriteHeader(503)
			return
		}
		h.Consent(w, r, Consent{ID: handle, CSRF: csrf, ClientID: ar.GetClient().GetID(), Subject: id.Subject, Scopes: slices.Clone(ar.GetRequestedScopes())})
	})
	mux.HandleFunc("GET "+authorizePath+"/resume", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		q, parseErr := url.ParseQuery(r.URL.RawQuery)
		if parseErr != nil || len(q) != 1 || len(q["id"]) != 1 || q.Get("id") == "" {
			w.WriteHeader(400)
			return
		}
		browserHash, ok := ssohttp.ReadBrowserCookie(r)
		if !ok {
			w.WriteHeader(403)
			return
		}
		handle := q.Get("id")
		st, found, err := db.PeekLogin(r.Context(), digest(handle), browserHash)
		if err != nil {
			w.WriteHeader(503)
			return
		}
		if !found {
			w.WriteHeader(403)
			return
		}
		id, err := h.Login.Current(r)
		if loginUnavailable(err) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if err != nil || !id.SatisfiesAuth(handle, st.Force, st.MaxAge, time.Now()) {
			w.WriteHeader(401)
			return
		}
		rebuilt, err := http.NewRequestWithContext(r.Context(), "GET", c.Issuer+authorizePath+"?"+st.Query, nil)
		if err != nil {
			w.WriteHeader(500)
			return
		}
		origQ := rebuilt.URL.Query()
		if !c.registered(r.Context(), origQ) {
			w.WriteHeader(403)
			return
		}
		p, _ := c.protocol(r.Context(), origQ.Get("client_id"), origQ.Get("redirect_uri"))
		ar, err := p.NewAuthorizeRequest(r.Context(), rebuilt)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		access := ax.Access{Subject: id.Subject, ClientID: ar.GetClient().GetID(), Audience: c.Audience, Scopes: ar.GetRequestedScopes()}
		if err := h.Bound(r.Context(), id.SessionRef, access); err != nil {
			if errors.Is(err, ax.ErrDenied) {
				ssohttp.RedirectError(w, r, origQ.Get("redirect_uri"), "access_denied", origQ.Get("state"), c.Issuer)
				return
			}
			ssohttp.RedirectError(w, r, origQ.Get("redirect_uri"), "temporarily_unavailable", origQ.Get("state"), c.Issuer)
			return
		}
		_, promptConsent, _, _ := ssohttp.ParsePrompt(origQ.Get("prompt"))
		if !promptConsent && h.Consents != nil {
			remembered, err := c.hasRememberedConsent(r.Context(), db, h, id.Subject, ar.GetClient().GetID(), ar.GetRequestedScopes())
			if err != nil {
				ssohttp.RedirectError(w, r, origQ.Get("redirect_uri"), "temporarily_unavailable", origQ.Get("state"), c.Issuer)
				return
			}
			if remembered {
				c.authorize(db, h, w, rebuilt, "", digest(handle), browserHash, false, st.At, id)
				return
			}
		}
		consentHandle, csrf := random(), random()
		err = db.CompleteLogin(r.Context(), digest(handle), browserHash, digest(consentHandle), id.SessionRef, browserProof(c, id, csrf, browserHash), st.Query, st.At, access, origQ.Get("redirect_uri"))
		if errors.Is(err, ax.ErrDenied) {
			w.WriteHeader(403)
			return
		}
		if err != nil {
			w.WriteHeader(503)
			return
		}
		h.Consent(w, r, Consent{ID: consentHandle, CSRF: csrf, ClientID: ar.GetClient().GetID(), Subject: id.Subject, Scopes: slices.Clone(ar.GetRequestedScopes())})
	})
	mux.HandleFunc("POST /approve", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		id, err := h.Login.Current(r)
		if loginUnavailable(err) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if err != nil || id.AuthTime.IsZero() || r.Header.Get("Origin") != c.Issuer {
			w.WriteHeader(403)
			return
		}
		browserHash, ok := ssohttp.ReadBrowserCookie(r)
		if !ok {
			w.WriteHeader(403)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16384)
		if err := r.ParseForm(); err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				w.WriteHeader(413)
				return
			}
			w.WriteHeader(400)
			return
		}
		if len(r.PostForm["id"]) != 1 || len(r.PostForm["csrf"]) != 1 || r.URL.RawQuery != "" {
			w.WriteHeader(400)
			return
		}
		isDeny := false
		hasOfflineConsent := false
		remember := h.Consents != nil
		for k, vals := range r.PostForm {
			if len(vals) != 1 {
				w.WriteHeader(400)
				return
			}
			switch k {
			case "id", "csrf":
			case "decision":
				if vals[0] != "deny" {
					w.WriteHeader(400)
					return
				}
				isDeny = true
			case "offline_access":
				if vals[0] != "approve" {
					w.WriteHeader(400)
					return
				}
				hasOfflineConsent = true
			case "remember":
				if h.Consents == nil || (vals[0] != "true" && vals[0] != "false") {
					w.WriteHeader(400)
					return
				}
				remember = vals[0] == "true"
			default:
				w.WriteHeader(400)
				return
			}
		}
		if isDeny && (hasOfflineConsent || r.PostForm.Has("remember")) {
			w.WriteHeader(400)
			return
		}
		pf := browserProof(c, id, r.PostForm.Get("csrf"), browserHash)
		query, at, err := db.Pending(r.Context(), digest(r.PostForm.Get("id")), id.SessionRef, pf)
		if err != nil {
			w.WriteHeader(503)
			return
		}
		if query == "" {
			w.WriteHeader(403)
			return
		}
		rebuilt, err := http.NewRequestWithContext(r.Context(), "GET", c.Issuer+"/authorize?"+query, nil)
		if err != nil {
			w.WriteHeader(500)
			return
		}

		if isDeny {
			q := rebuilt.URL.Query()
			if !c.registered(r.Context(), q) {
				w.WriteHeader(403)
				return
			}
			dest, e := db.Deny(r.Context(), digest(r.PostForm.Get("id")), id.SessionRef, pf, q.Get("redirect_uri"), q.Get("state"))
			if e != nil {
				if errors.Is(e, ax.ErrDenied) {
					w.WriteHeader(403)
					return
				}
				w.WriteHeader(503)
				return
			}
			http.Redirect(w, r, dest, 303)
			return
		}
		reqScopes := strings.Split(rebuilt.URL.Query().Get("scope"), " ")
		wantsOffline := slices.Contains(reqScopes, "offline_access")
		if wantsOffline && (h.Refresh == nil || !hasOfflineConsent) {
			w.WriteHeader(400)
			return
		}
		if !wantsOffline && hasOfflineConsent {
			w.WriteHeader(400)
			return
		}
		c.authorize(db, h, w, rebuilt, digest(r.PostForm.Get("id")), "", "", remember, at, id)
	})
}
