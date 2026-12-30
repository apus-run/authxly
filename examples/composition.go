package consumer

import (
	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/contrib/fosite"
	"net/http"
)

// Measured counts token requests before the policy runs. Other endpoints
// still pass through policy. The outer access log sees the full handler.
func Measured(c fosite.Config, h ax.Dependencies, m *TokenMeter, policy ax.EndpointMiddleware, accessLog ax.Middleware) (http.Handler, error) {
	handler, err := fosite.New(c, h, m.Measure, policy)
	if err != nil {
		return nil, err
	}
	return accessLog(handler), nil
}
