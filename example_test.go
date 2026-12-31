package authxly_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"

	ax "github.com/apus-run/authxly"
)

func ExampleEndpointMiddleware() {
	var audit ax.EndpointMiddleware = func(e ax.Endpoint, next http.Handler) http.Handler {
		if e != ax.EndpointToken {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Println(e, r.Method)
			next.ServeHTTP(w, r)
		})
	}
	h := audit(ax.EndpointToken, http.NotFoundHandler())
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/tenant/exchange", nil))
	// Output: token POST
}

func ExampleClient() {
	client := ax.Client{
		ID: "web", Enabled: true, GrantTypes: []ax.GrantType{ax.GrantTypeAuthorizationCode},
		RedirectURIs: []string{"https://rp.example/callback"},
		Audiences:    []string{"api"}, Scopes: []string{"openid", "profile"},
	}
	fmt.Println(client.Allows(ax.GrantTypeAuthorizationCode, "api", []string{"openid"}))
	fmt.Println(client.MatchesRedirect("https://rp.example/callback"))
	// Output:
	// true
	// true
}
