package consumer

import (
	"net/http"
	"sync/atomic"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/contrib/fosite"
)

// TokenMeter belongs to the host. Keep its concrete handle for custom methods.
type TokenMeter struct{ requests atomic.Uint64 }

func (m *TokenMeter) Count() uint64 { return m.requests.Load() }

func (m *TokenMeter) Decorate(next ax.Provider) ax.Provider {
	return metered{Provider: next, meter: m}
}

type metered struct {
	ax.Provider
	meter *TokenMeter
}

func (m metered) Token(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		m.meter.requests.Add(1)
	}
	m.Provider.Token(w, r)
}

// Count attempts before invoking the host-supplied policy layer.
func Measured(base *fosite.Provider, m *TokenMeter, policy ax.Decorator) (http.Handler, error) {
	return base.Decorate(m.Decorate, policy)
}
