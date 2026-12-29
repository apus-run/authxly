module github.com/apus-run/authxly/contrib/oidcclient

go 1.27.5

require (
	github.com/coreos/go-oidc/v3 v3.14.1
	golang.org/x/oauth2 v0.38.0
	github.com/apus-run/authxly v0.0.0
)

replace github.com/apus-run/authxly => ../..

require (
	github.com/go-jose/go-jose/v4 v4.1.9 // indirect
	golang.org/x/crypto v0.60.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)
