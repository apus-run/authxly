package authxly

import (
	"mime"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/apus-run/authxly/internal/browser"
)

// UI is called once at assembly. Return a local path and its GET/POST handler.
type UI func(Interactions) (string, http.Handler)

// Interactions uses the request context and interaction ID captured by Bind.
// Use Get on GET and one of Resume, Approve or Deny on POST.
type Interactions interface {
	Get(Binding) (Prompt, error)
	Resume(Binding) (Redirect, error)
	Approve(Binding, GrantDecision) (Redirect, error)
	Deny(Binding) (Redirect, error)
}

type PromptKind string

const (
	PromptLogin          PromptKind = "login"
	PromptReauthenticate PromptKind = "reauthenticate"
	PromptConsent        PromptKind = "consent"
)

// Prompt contains only display data and one-use form values.
type Prompt struct {
	Action                      string // issuer-prefixed form target without query parameters
	Kind                        PromptKind
	ID, CSRF, ClientID, Subject string
	Scopes                      []string
	Force                       bool
	MaxAge                      *time.Duration
}

// GrantDecision requires an explicit, nonempty selection.
type GrantDecision struct {
	Scopes            []string
	Remember, Offline bool
}

func validSelection(scopes, offered []string) bool {
	return scopeSubset(scopes, offered) && (!slices.Contains(offered, "openid") || slices.Contains(scopes, "openid"))
}

// ValidFor checks the selected scopes and separate offline consent against the offer.
func (d GrantDecision) ValidFor(offered []string) bool {
	return validSelection(d.Scopes, offered) && d.Offline == slices.Contains(d.Scopes, "offline_access")
}

// Binding is opaque and valid only for the incoming interaction request.
type Binding = browser.Binding

// Redirect is a provider-created HTTP handler. A zero value refuses to redirect.
type Redirect = browser.Redirect

// Bind parses the original request before the host reads its form. A GET carries
// only id. A POST carries id, csrf and the host's decision in the form body.
func Bind(r *http.Request) (Binding, error) {
	if r == nil || r.URL == nil || r.Form != nil || r.PostForm != nil {
		return Binding{}, ErrDenied
	}
	switch r.Method {
	case http.MethodGet:
		q, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(q) != 1 {
			return Binding{}, ErrDenied
		}
		r.Form = q
	case http.MethodPost:
		mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mt != "application/x-www-form-urlencoded" || r.URL.RawQuery != "" || r.Body == nil || len(r.Header.Values("Origin")) != 1 {
			return Binding{}, ErrDenied
		}
		r.Body = http.MaxBytesReader(nil, r.Body, 16<<10)
		if r.ParseForm() != nil || len(r.PostForm["csrf"]) != 1 || r.PostForm.Get("csrf") == "" {
			return Binding{}, ErrDenied
		}
	default:
		return Binding{}, ErrDenied
	}
	if len(r.Form["id"]) != 1 || r.Form.Get("id") == "" {
		return Binding{}, ErrDenied
	}
	return browser.Bind(r, r.Form.Get("id"), r.Form.Get("csrf")), nil
}

// FormUI serves a standard interaction form at path. The host renders the GET
// prompt, including hidden id and csrf fields. POST decision is resume, deny or
// approve. Approval uses repeated scope fields and optional remember=yes and
// offline=yes checkboxes. Only the separate offline checkbox adds offline_access.
// For a custom form protocol, implement UI directly.
func FormUI(path string, render func(http.ResponseWriter, *http.Request, Prompt)) UI {
	if render == nil {
		return nil
	}
	return func(ui Interactions) (string, http.Handler) {
		return path, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, err := Bind(r)
			if err != nil {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if r.Method == http.MethodGet {
				p, err := ui.Get(b)
				if err != nil {
					interactionError(w, err)
					return
				}
				render(w, r, p)
				return
			}
			next, err := submitInteraction(ui, b, r.PostForm)
			if err != nil {
				interactionError(w, err)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func interactionError(w http.ResponseWriter, err error) {
	if IsDenied(err) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	w.WriteHeader(http.StatusServiceUnavailable)
}

func submitInteraction(ui Interactions, b Binding, form url.Values) (Redirect, error) {
	if len(form["decision"]) != 1 {
		return Redirect{}, ErrDenied
	}
	switch form.Get("decision") {
	case "resume":
		return ui.Resume(b)
	case "deny":
		return ui.Deny(b)
	case "approve":
		for _, key := range []string{"remember", "offline"} {
			if form.Has(key) && (len(form[key]) != 1 || form.Get(key) != "yes") {
				return Redirect{}, ErrDenied
			}
		}
		d := GrantDecision{Scopes: slices.Clone(form["scope"]), Remember: form.Has("remember"), Offline: form.Has("offline")}
		if slices.Contains(d.Scopes, "offline_access") {
			return Redirect{}, ErrDenied
		}
		if d.Offline {
			d.Scopes = append(d.Scopes, "offline_access")
		}
		return ui.Approve(b, d)
	default:
		return Redirect{}, ErrDenied
	}
}
