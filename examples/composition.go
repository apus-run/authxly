package consumer

import (
	"net/http"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/contrib/fosite"
)

// Measured counts token requests before the policy runs. Other endpoints
// still pass through policy. The outer access log sees the full handler.
func Measured(a *ax.Authority, c fosite.Config, m *TokenMeter, policy ax.EndpointMiddleware, accessLog ax.Middleware) (http.Handler, error) {
	handler, err := fosite.New(a, c, m.Measure, policy)
	if err != nil {
		return nil, err
	}
	return accessLog(handler), nil
}
