package authxly

import (
	"context"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/apus-run/authxly/internal/browser"
)

type InteractionID string

// UI is called once at assembly. Return a local path and its GET/POST handler.
type UI func(Interactions) (string, http.Handler)

type Interactions interface {
	Get(context.Context, InteractionID, Binding) (Prompt, error)
	Resume(context.Context, InteractionID, Binding) (Redirect, error)
	Approve(context.Context, InteractionID, Binding, GrantDecision) (Redirect, error)
	Deny(context.Context, InteractionID, Binding) (Redirect, error)
}

type PromptKind string

const (
	PromptLogin          PromptKind = "login"
	PromptReauthenticate PromptKind = "reauthenticate"
	PromptConsent        PromptKind = "consent"
)

// Prompt contains only display data and one-use form values.
type Prompt struct {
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
