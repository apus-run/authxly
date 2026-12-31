package authxly

import "net/http"

// EndpointMiddleware is applied once at assembly per enabled endpoint.
// Return next unchanged for other operations. The first middleware is outermost.
type EndpointMiddleware func(Endpoint, http.Handler) http.Handler
