package consumer

import (
	"context"
	"html/template"
	"net/http"

	ax "github.com/apus-run/authxly"
	opimpl "github.com/apus-run/authxly/contrib/fosite"
	dbstore "github.com/apus-run/authxly/storage/db"
	galadb "github.com/apus-run/gala/components/db"
)

var (
	consentPage = template.Must(template.New("consent").Parse(`<!doctype html>
<html lang="zh-CN"><body>
<h1>授权确认</h1>
<p>当前账号：{{.Subject}}</p>
<p>应用标识：{{.ClientID}}</p>
<ul>{{range .Scopes}}<li>{{.}}</li>{{end}}</ul>
<form method="post" action="/approve">
<input type="hidden" name="id" value="{{.ID}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<button type="submit">同意授权</button>
<button type="submit" name="decision" value="deny">拒绝</button>
</form>
</body></html>`))

	loginPage = template.Must(template.New("login").Parse(`<!doctype html>
<html lang="zh-CN"><body>
<h1>{{if .Force}}请重新验证身份{{else}}统一身份登录{{end}}</h1>
<p>应用标识：{{.ClientID}}</p>
<form method="post" action="{{.Action}}">
<input type="hidden" name="interaction_id" value="{{.InteractionID}}">
<button type="submit">继续登录</button>
</form>
</body></html>`))

	logoutPage = template.Must(template.New("logout").Parse(`<!doctype html>
<html lang="zh-CN"><body>
<h1>退出当前登录会话</h1>
<p>当前账号：{{.Subject}}{{if .ClientID}} · 发起应用：{{.ClientID}}{{end}}</p>
<p>退出将撤销当前会话关联的授权，不保证清除其他应用本地会话。</p>
<form method="post" action="/logout">
<input type="hidden" name="id" value="{{.ID}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<button type="submit" name="decision" value="confirm">确认退出</button>
<button type="submit" name="decision" value="cancel">取消</button>
</form>
</body></html>`))
)

func setSafeHTMLHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; form-action 'self'")
}

// RenderConsent writes a hardened HTML consent confirmation page with explicit approve and deny controls.
func RenderConsent(w http.ResponseWriter, _ *http.Request, v ax.Consent) {
	setSafeHTMLHeaders(w)
	_ = consentPage.Execute(w, v)
}

// RenderLogin returns a BeginLogin handler rendering an opaque-handle login/reauthentication form.
func RenderLogin(action string) func(http.ResponseWriter, *http.Request, ax.LoginRequest) {
	if action == "" {
		action = "/login"
	}
	return func(w http.ResponseWriter, _ *http.Request, req ax.LoginRequest) {
		setSafeHTMLHeaders(w)
		w.WriteHeader(http.StatusUnauthorized)
		_ = loginPage.Execute(w, struct {
			Action        string
			InteractionID string
			ClientID      string
			Force         bool
		}{
			Action:        action,
			InteractionID: req.InteractionID,
			ClientID:      req.ClientID,
			Force:         req.Force || (req.MaxAge != nil && *req.MaxAge == 0),
		})
	}
}

// RenderLogout writes a hardened HTML logout confirmation page with explicit confirm and cancel controls.
func RenderLogout(w http.ResponseWriter, _ *http.Request, v ax.LogoutConfirmation) {
	setSafeHTMLHeaders(w)
	_ = logoutPage.Execute(w, v)
}

// MountFull demonstrates full host assembly with ReadProfile, SSO login/reauth, and RP-Initiated logout UI.
func MountFull(
	mux *http.ServeMux,
	provider galadb.Provider,
	c opimpl.Config,
	login ax.Current,
	status ax.SessionStatus,
	policy ax.Policy,
	endSession func(context.Context, string) error,
	readProfile ax.ReadProfile,
) error {
	op, err := opimpl.New(c, ax.Dependencies{
		Store:       ax.Namespace(dbstore.New(provider), c.Issuer),
		Login:       login,
		Status:      status,
		Policy:      policy,
		Consent:     RenderConsent,
		BeginLogin:  RenderLogin("/login"),
		EndSession:  endSession,
		Logout:      RenderLogout,
		ReadProfile: readProfile,
	})
	if err != nil {
		return err
	}
	mux.Handle("/", op)
	return nil
}
