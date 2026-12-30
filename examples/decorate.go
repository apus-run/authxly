package consumer

import (
	"net/http"
	"sync/atomic"

	ax "github.com/apus-run/authxly"
)

// TokenMeter counts token requests on either engine, including custom URLs.
type TokenMeter struct{ requests atomic.Uint64 }

func (m *TokenMeter) Count() uint64 { return m.requests.Load() }
func (m *TokenMeter) Measure(e ax.Endpoint, next http.Handler) http.Handler {
	if e != ax.EndpointToken {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.requests.Add(1)
		next.ServeHTTP(w, r)
	})
}
