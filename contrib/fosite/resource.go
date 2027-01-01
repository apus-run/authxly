package fosite

import (
	"net/url"
	"slices"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/check"
)

// target resolves a new authorization or verifies an existing binding. A
// legacy non-URI default may be inherited but never sent as a resource.
func (c providerConfig) target(v url.Values, client ax.Client, bound string) (string, error) {
	target := bound
	if target == "" {
		target = c.Audience
	}
	if values, ok := v["resource"]; ok {
		if len(values) != 1 || !check.Resource(values[0]) || bound != "" && values[0] != bound {
			return "", check.InvalidTarget
		}
		target = values[0]
	}
	if (target != c.Audience && !slices.Contains(c.host.Resources, target)) || !slices.Contains(client.Audiences, target) {
		return "", check.InvalidTarget
	}
	return target, nil
}
