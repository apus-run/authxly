// Package ssohttp implements shared HTTP protocol helpers for M1.4 SSO
// (prompt, max_age, browser binding cookie, error redirects) and RP-Initiated
// Logout confirmation & execution.
package ssohttp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	ax "github.com/apus-run/authxly"
)

const (
	// BrowserCookieName is the host-only, Secure, HttpOnly browser binding cookie.
	BrowserCookieName = "__Host-ax_bind"
	maxFormBytes      = 16384
	maxMaxAgeSeconds  = int64(1) << 32
)

// ParsePrompt validates the OIDC prompt parameter.
// Allowed values: none, login, consent (space-separated, no duplicates).
// none MUST NOT be combined with any other value.
func ParsePrompt(raw string) (force, consent, none bool, err error) {
	if raw == "" {
		return false, false, false, nil
	}
	parts := strings.Split(raw, " ")
	seen := make(map[string]bool, len(parts))
	for _, p := range parts {
		if p == "" || seen[p] {
			return false, false, false, ax.ErrDenied
		}
		seen[p] = true
		switch p {
		case "none":
			none = true
		case "login":
			force = true
		case "consent":
			consent = true
		default:
			return false, false, false, ax.ErrDenied
		}
	}
	if none && (force || consent) {
		return false, false, false, ax.ErrDenied
	}
	return force, consent, none, nil
}

// ParseMaxAge parses the OIDC max_age parameter (non-negative integer seconds).
func ParseMaxAge(raw string) (*time.Duration, error) {
	if raw == "" {
		return nil, nil
	}
	for i := range len(raw) {
		if raw[i] < '0' || raw[i] > '9' {
			return nil, ax.ErrDenied
		}
	}
	secs, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || secs < 0 || secs > maxMaxAgeSeconds {
		return nil, ax.ErrDenied
	}
	d := time.Duration(secs) * time.Second
	return &d, nil
}

// Digest returns the lowercase hex SHA-256 digest of s.
func Digest(s string) string {
	b := sha256.Sum256([]byte(s))
	return hex.EncodeToString(b[:])
}

// RandomToken returns a 256-bit cryptographically random hex string.
func RandomToken() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// EnsureBrowserCookie returns the SHA-256 digest of the browser binding cookie,
// issuing a new Secure, HttpOnly, host-only cookie if absent.
func EnsureBrowserCookie(w http.ResponseWriter, r *http.Request) string {
	if h, ok := ReadBrowserCookie(r); ok {
		return h
	}
	val := RandomToken()
	http.SetCookie(w, &http.Cookie{
		Name:     BrowserCookieName,
		Value:    val,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	return Digest(val)
}

// ReadBrowserCookie reads and hashes the browser binding cookie if present.
func ReadBrowserCookie(r *http.Request) (string, bool) {
	c, err := r.Cookie(BrowserCookieName)
	if err != nil || c.Value == "" {
		return "", false
	}
	return Digest(c.Value), true
}

// RedirectError redirects to a previously validated redirect_uri with an OAuth2/OIDC error.
func RedirectError(w http.ResponseWriter, r *http.Request, redirectURI, errCode, state, issuer string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	u, err := url.Parse(redirectURI)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Fragment != "" || u.User != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	q := u.Query()
	q.Del("code")
	q.Set("error", errCode)
	if state != "" {
		q.Set("state", state)
	}
	if issuer != "" {
		q.Set("iss", issuer)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}

// LogoutService serves the RP-Initiated /logout confirmation and execution endpoint.
type LogoutService struct {
	Host       ax.Dependencies
	Issuer     func(*http.Request) string
	VerifyHint func(ctx context.Context, raw string) (clientID, subject string, ok bool)
}

var defaultLogoutPage = template.Must(template.New("logout").Parse(
	`<!doctype html><meta charset="utf-8"><form method="post" action="{{.Action}}">` +
		`<input type="hidden" name="id" value="{{.ID}}">` +
		`<input type="hidden" name="csrf" value="{{.CSRF}}">` +
		`<button type="submit" name="decision" value="confirm">Sign out</button>` +
		`<button type="submit" name="decision" value="cancel">Cancel</button>` +
		`</form>`))

func logoutProof(issuer, ref, csrf string) string {
	raw, _ := json.Marshal([]string{issuer, ref, csrf})
	return Digest(string(raw))
}

func (s LogoutService) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		issuer := s.Issuer(r)
		db := ax.Ledger{Store: s.Host.Store, Issuer: issuer}

		switch r.Method {
		case http.MethodGet:
			q, err := url.ParseQuery(r.URL.RawQuery)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			s.renderConfirm(w, r, db, issuer, q)
		case http.MethodPost:
			mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || mt != "application/x-www-form-urlencoded" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxFormBytes))
			if err != nil {
				var maxErr *http.MaxBytesError
				if errors.As(err, &maxErr) {
					w.WriteHeader(http.StatusRequestEntityTooLarge)
					return
				}
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			form, err := url.ParseQuery(string(body))
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if form.Has("id") || form.Has("csrf") || form.Has("decision") {
				s.executeConfirm(w, r, db, issuer, form)
				return
			}
			if r.URL.RawQuery != "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			s.renderConfirm(w, r, db, issuer, form)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
}

// A missing session is a normal logout outcome. A lookup failure is not.
func (s LogoutService) current(r *http.Request) (ax.Identity, error) {
	id, err := s.Host.Browser.Login.Current(r)
	if ax.IsDenied(err) || errors.Is(err, http.ErrNoCookie) {
		return ax.Identity{}, nil
	}
	if id.SessionRef == "" || id.AuthTime.IsZero() {
		return ax.Identity{}, err
	}
	return id, err
}

func (s LogoutService) renderConfirm(w http.ResponseWriter, r *http.Request, db ax.Ledger, issuer string, params url.Values) {
	for k, vals := range params {
		switch k {
		case "id_token_hint", "client_id", "post_logout_redirect_uri", "state":
			if len(vals) != 1 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}
	}
	id, err := s.current(r)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if id.Subject == "" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "signed out")
		return
	}

	clientID := params.Get("client_id")
	if hint := params.Get("id_token_hint"); hint != "" {
		if s.VerifyHint == nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		hClient, hSub, ok := s.VerifyHint(r.Context(), hint)
		if !ok || hClient == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if clientID != "" && clientID != hClient {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if hSub != "" && hSub != id.Subject {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		clientID = hClient
	}

	redirectURI := ""
	if rawRedirect := params.Get("post_logout_redirect_uri"); rawRedirect != "" && clientID != "" {
		if s.logoutRedirect(r.Context(), clientID, rawRedirect) != nil {
			redirectURI = rawRedirect
		}
	}
	state := ""
	if redirectURI != "" {
		state = params.Get("state")
	}

	browserHash := EnsureBrowserCookie(w, r)
	handle, csrf := RandomToken(), RandomToken()
	proof := logoutProof(issuer, id.SessionRef, csrf)
	if err := db.BeginLogoutConfirm(r.Context(), Digest(handle), id.SessionRef, id.Subject, browserHash, proof, clientID, redirectURI, state, time.Now()); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}

	conf := ax.LogoutConfirmation{
		Action:                action(issuer, r.URL.Path),
		ID:                    handle,
		CSRF:                  csrf,
		ClientID:              clientID,
		Subject:               id.Subject,
		PostLogoutRedirectURI: redirectURI,
		State:                 state,
	}
	if s.Host.Browser.Logout != nil {
		s.Host.Browser.Logout(w, r, conf)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; form-action 'self'")
	_ = defaultLogoutPage.Execute(w, conf)
}

func (s LogoutService) logoutRedirect(ctx context.Context, clientID, target string) *url.URL {
	if target == "" || clientID == "" {
		return nil
	}
	// ResolveClient validates every registered logout URI as HTTPS.
	client, found, err := s.Host.ResolveClient(ctx, clientID)
	if err != nil || !found || !slices.Contains(client.LogoutRedirectURIs, target) {
		return nil
	}
	u, _ := url.Parse(target)
	return u
}

func (s LogoutService) executeConfirm(w http.ResponseWriter, r *http.Request, db ax.Ledger, issuer string, form url.Values) {
	if r.URL.RawQuery != "" || !sameOrigin(r, issuer) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	browserHash, ok := ReadBrowserCookie(r)
	if !ok {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if len(form["id"]) != 1 || len(form["csrf"]) != 1 || form.Get("id") == "" || form.Get("csrf") == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	decision := form.Get("decision")
	if decision != "" && decision != "confirm" && decision != "cancel" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	for k := range form {
		if k != "id" && k != "csrf" && k != "decision" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	}

	id, err := s.current(r)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if id.Subject == "" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	proof := logoutProof(issuer, id.SessionRef, form.Get("csrf"))
	handleHash := Digest(form.Get("id"))

	if decision == "cancel" {
		if err := db.CancelLogout(r.Context(), handleHash, id.SessionRef, browserHash, proof); err != nil {
			if ax.IsDenied(err) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "logout cancelled")
		return
	}

	st, err := db.ConfirmLogout(r.Context(), handleHash, id.SessionRef, browserHash, proof, time.Now())
	if err != nil {
		if ax.IsDenied(err) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}

	if err := s.Host.Browser.EndSession(r.Context(), st.SessionRef); err != nil {
		// Barrier f/<ref> and logout_pending/<ref> remain intact for safe retry (A18).
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, "logout pending")
		return
	}

	if err := db.CompleteLogout(r.Context(), st.SessionRef, time.Now()); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}

	if u := s.logoutRedirect(r.Context(), st.ClientID, st.RedirectURI); u != nil {
		if st.State != "" {
			q := u.Query()
			q.Set("state", st.State)
			u.RawQuery = q.Encode()
		}
		http.Redirect(w, r, u.String(), http.StatusSeeOther)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "signed out")
}

func sameOrigin(r *http.Request, issuer string) bool {
	u, err := ax.ParseIssuer(issuer)
	return err == nil && len(r.Header.Values("Origin")) == 1 && r.Header.Get("Origin") == "https://"+strings.TrimSuffix(strings.ToLower(u.Host), ":443")
}
func action(issuer, path string) string {
	u, err := ax.ParseIssuer(issuer)
	if err != nil {
		return ""
	}
	return u.Path + path
}
