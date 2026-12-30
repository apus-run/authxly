package authxly

import "net/http"

// Endpoint identifies an operation independently of its URL and HTTP method.
type Endpoint string

const (
	EndpointAuthorize   Endpoint = "authorize"
	EndpointToken       Endpoint = "token"
	EndpointDiscovery   Endpoint = "discovery"
	EndpointJWKS        Endpoint = "jwks"
	EndpointUserInfo    Endpoint = "userinfo"
	EndpointIntrospect  Endpoint = "introspect"
	EndpointRevoke      Endpoint = "revoke"
	EndpointDevice      Endpoint = "device_authorization"
	EndpointPAR         Endpoint = "par"
	EndpointLogout      Endpoint = "logout"
	EndpointInteraction Endpoint = "interaction"
	EndpointCallback    Endpoint = "authorization_callback"
)

// EndpointMiddleware is applied once at assembly per enabled endpoint.
// Return next unchanged for other operations. The first middleware is outermost.
type EndpointMiddleware func(Endpoint, http.Handler) http.Handler
