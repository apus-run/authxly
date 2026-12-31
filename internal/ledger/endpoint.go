package ledger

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
	EndpointResume      Endpoint = "interaction_resume"
	EndpointCallback    Endpoint = "authorization_callback"
)
