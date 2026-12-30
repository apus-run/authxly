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
<form method="post" action="/interaction">
{{range .Scopes}}
{{if eq . "openid"}}<input type="hidden" name="scope" value="openid">openid（必需）
{{else if eq . "offline_access"}}<label><input type="checkbox" name="offline" value="yes">允许离线访问</label>
{{else}}<label><input type="checkbox" name="scope" value="{{.}}">{{.}}</label>{{end}}
{{end}}
<input type="hidden" name="id" value="{{.ID}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<button type="submit" name="decision" value="approve">同意授权</button>
<button type="submit" name="decision" value="deny">拒绝</button>
</form>
</body></html>`))

	loginPage = template.Must(template.New("login").Parse(`<!doctype html>
<html lang="zh-CN"><body>
<h1>{{if .Force}}请重新验证身份{{else}}统一身份登录{{end}}</h1>
<p>应用标识：{{.ClientID}}</p>
<form method="post" action="/login">
<input type="hidden" name="id" value="{{.ID}}">
<button type="submit">前往登录</button>
</form>
<form method="post" action="/interaction">
<input type="hidden" name="id" value="{{.ID}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<button name="decision" value="resume">登录完成，继续授权</button>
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

// InteractionUI is shared by both providers. The host authenticates at /login
// with its own CSRF protection and returns to /interaction?id=… after login.
func InteractionUI(ui ax.Interactions) (string, http.Handler) {
	return "/interaction", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSafeHTMLHeaders(w)
		b, err := ax.Bind(r)
		if err != nil {
			w.WriteHeader(403)
			return
		}
		id := ax.InteractionID(r.Form.Get("id"))
		var next ax.Redirect
		if r.Method == "GET" {
			var p ax.Prompt
			p, err = ui.Get(r.Context(), id, b)
			if err == nil {
				renderPrompt(w, p)
				return
			}
		} else if len(r.PostForm["decision"]) == 1 {
			switch r.PostForm.Get("decision") {
			case "resume":
				next, err = ui.Resume(r.Context(), id, b)
			case "deny":
				next, err = ui.Deny(r.Context(), id, b)
			case "approve":
				d := ax.GrantDecision{Scopes: r.PostForm["scope"], Offline: r.PostForm.Get("offline") == "yes"}
				if d.Offline {
					d.Scopes = append(d.Scopes, "offline_access")
				}
				next, err = ui.Approve(r.Context(), id, b, d)
			default:
				err = ax.ErrDenied
			}
		} else {
			err = ax.ErrDenied
		}
		if err != nil {
			if ax.IsDenied(err) {
				w.WriteHeader(403)
			} else {
				w.WriteHeader(503)
			}
			return
		}
		next.ServeHTTP(w, r)
	})
}

func renderPrompt(w http.ResponseWriter, p ax.Prompt) {
	setSafeHTMLHeaders(w)
	if p.Kind == ax.PromptConsent {
		_ = consentPage.Execute(w, p)
		return
	}
	w.WriteHeader(http.StatusUnauthorized)
	_ = loginPage.Execute(w, p)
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
		UI:          InteractionUI,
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
