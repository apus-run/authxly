package authxly_test

import (
	"context"
	"errors"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/internal/protocol"
	"github.com/apus-run/authxly/storage/memory"
)

func TestPublicRedirectURIValidationAndMatching(t *testing.T) {
	const schemeHTTP = "http://"
	loopbackV4 := schemeHTTP + "127.0.0.1/callback"
	loopbackV4Port := schemeHTTP + "127.0.0.1:49152/callback"
	loopbackV4Fixed := schemeHTTP + "127.0.0.1:8080/callback"
	loopbackV6 := schemeHTTP + "[::1]/callback"
	loopbackV6Port := schemeHTTP + "[::1]:51234/callback"
	localhostURI := schemeHTTP + "localhost:8080/callback"
	plainHTTP := schemeHTTP + "app.example.com/cb"
	httpsSPA := "https://app.example.com/cb"
	customMobile := "com.example.app:/oauth/cb"

	// Confidential clients: HTTPS only.
	if !ax.ValidRedirectURI(httpsSPA, false) {
		t.Fatalf("confidential HTTPS URI must be valid")
	}
	for _, bad := range []string{loopbackV4, loopbackV6, customMobile, plainHTTP, localhostURI, httpsSPA + "#frag", httpsSPA + "?code=1"} {
		if ax.ValidRedirectURI(bad, false) {
			t.Fatalf("confidential client must reject %q", bad)
		}
	}

	// Public clients: HTTPS, IP loopback literal, and reverse-DNS custom scheme.
	for _, good := range []string{httpsSPA, loopbackV4, loopbackV4Port, loopbackV6, loopbackV6Port, customMobile} {
		if !ax.ValidRedirectURI(good, true) {
			t.Fatalf("public client must accept %q", good)
		}
	}
	for _, bad := range []string{
		plainHTTP,
		localhostURI,
		"javascript:alert(1)",
		"myapp:/cb", // lacks reverse-DNS dot
		"com.example.app:/cb#frag",
		"com.example.app:/cb?state=1",
		schemeHTTP + "127.0.0.1:99999/callback",
	} {
		if ax.ValidRedirectURI(bad, true) {
			t.Fatalf("public client must reject %q", bad)
		}
	}

	// Matching rules: ephemeral port only when registered loopback omits port.
	if !ax.MatchRedirectURI(loopbackV4, loopbackV4Port, true) {
		t.Fatalf("ephemeral port on 127.0.0.1 must match")
	}
	if !ax.MatchRedirectURI(loopbackV6, loopbackV6Port, true) {
		t.Fatalf("ephemeral port on ::1 must match")
	}
	if ax.MatchRedirectURI(loopbackV4Fixed, loopbackV4Port, true) {
		t.Fatalf("fixed loopback port must not match different port")
	}
	if ax.MatchRedirectURI(loopbackV4, schemeHTTP+"127.0.0.1:49152/other", true) {
		t.Fatalf("loopback path mismatch must not match")
	}
	if ax.MatchRedirectURI(httpsSPA, "https://app.example.com:8443/cb", true) {
		t.Fatalf("HTTPS SPA redirect must require exact match")
	}
	if !ax.MatchRedirectURI(customMobile, customMobile, true) {
		t.Fatalf("custom mobile scheme exact match must succeed")
	}
}

func TestPublicClientLedgerAndServiceRejection(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	l := ledger.Ledger{Store: memory.New(), Now: func() time.Time { return now }}
	const schemeHTTP = "http://"
	loopbackReg := schemeHTTP + "127.0.0.1/cb"
	loopbackEphemeral := schemeHTTP + "127.0.0.1:54321/cb"

	// SaveClient rejects loopback URI for confidential client, accepts for Public client.
	if _, err := l.SaveClient(ctx, ax.Client{GrantTypes: []ax.GrantType{ax.GrantTypeAuthorizationCode},
		ID:           "desktop",
		Enabled:      true,
		Public:       false,
		RedirectURIs: []string{loopbackReg},
		Scopes:       []string{"openid", "case.read"},
		Audiences:    []string{"api"},
	}); !errors.Is(err, ax.ErrInvalid) {
		t.Fatalf("confidential SaveClient must reject loopback URI, got %v", err)
	}

	view, err := l.SaveClient(ctx, ax.Client{GrantTypes: []ax.GrantType{ax.GrantTypeAuthorizationCode},
		ID:           "desktop",
		Enabled:      true,
		Public:       true,
		RedirectURIs: []string{loopbackReg},
		Scopes:       []string{"openid", "case.read"},
		Audiences:    []string{"api"},
	})
	if err != nil || !view.Public {
		t.Fatalf("public SaveClient: view=%+v err=%v", view, err)
	}

	// BeginAccess and Deny work with ephemeral loopback redirect.
	if err := l.BeginAccess(ctx, "p1", "sess1", "proof1", "scope=case.read", now, ax.Access{
		Subject:  "u1",
		ClientID: "desktop",
		Audience: "api",
		Scopes:   []string{"case.read"},
	}, loopbackEphemeral); err != nil {
		t.Fatalf("BeginAccess with ephemeral loopback: %v", err)
	}
	dest, err := l.Deny(ctx, "p1", "sess1", "proof1", loopbackEphemeral, "st1")
	if err != nil || dest == "" {
		t.Fatalf("Deny with ephemeral loopback: dest=%q err=%v", dest, err)
	}

	// Public client MUST be rejected from client_credentials PublishService.
	if ok, err := l.PublishService(ctx, ledger.ServiceIssue{AccessHash: "st-pub", Identity: ax.ServiceIdentity{ClientID: "desktop", Audience: "api", Scopes: []string{"case.read"}}, TTL: 10 * time.Minute}); ok || !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("public client must be denied PublishService: ok=%v err=%v", ok, err)
	}
}

func TestAllowMachineValidationAndIsolation(t *testing.T) {
	ctx := context.Background()

	// Disabled when AllowService is nil.
	var disabled protocol.Host
	if err := disabled.AllowMachine(ctx, ax.ServiceIdentity{ClientID: "svc-a", Audience: "api", Scopes: []string{"case.read"}}); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("nil AllowService err = %v, want ErrDenied", err)
	}

	called := false
	deps := protocol.Host{
		Tokens: ax.Tokens{
			AllowService: func(_ context.Context, id ax.ServiceIdentity) (bool, error) {
				called = true
				if id.ClientID == "down" {
					return false, errors.New("policy engine down")
				}
				return id.ClientID == "svc-a" && id.Audience == "api", nil
			},
		},
	}

	// Identity scopes are always rejected before calling AllowService.
	for _, forbidden := range []string{"openid", "profile", "email"} {
		called = false
		err := deps.AllowMachine(ctx, ax.ServiceIdentity{
			ClientID: "svc-a",
			Audience: "api",
			Scopes:   []string{"case.read", forbidden},
		})
		if !errors.Is(err, ax.ErrDenied) || called {
			t.Fatalf("scope %q: err=%v called=%v, want ErrDenied without calling AllowService", forbidden, err, called)
		}
	}

	// Valid machine scope succeeds.
	if err := deps.AllowMachine(ctx, ax.ServiceIdentity{ClientID: "svc-a", Audience: "api", Scopes: []string{"case.read"}}); err != nil {
		t.Fatalf("valid AllowMachine err = %v", err)
	}

	// Explicit deny returns ErrDenied.
	if err := deps.AllowMachine(ctx, ax.ServiceIdentity{ClientID: "svc-b", Audience: "api", Scopes: []string{"case.read"}}); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("denied client err = %v, want ErrDenied", err)
	}

	// Dependency failure propagates non-ErrDenied error.
	if err := deps.AllowMachine(ctx, ax.ServiceIdentity{ClientID: "down", Audience: "api", Scopes: []string{"case.read"}}); err == nil || errors.Is(err, ax.ErrDenied) {
		t.Fatalf("dependency failure err = %v, want operational error", err)
	}
}

func TestServiceTokenLifecycleAndClientRevocation(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC)
	l := ledger.Ledger{
		Store:  memory.New(),
		Issuer: "https://id.example.org",
		Now:    func() time.Time { return now },
	}

	// A machine client needs no synthetic browser callback.
	client := ax.Client{GrantTypes: []ax.GrantType{ax.GrantTypeClientCredentials}, ID: "svc-a", Enabled: true, Scopes: []string{"case.read"}, Audiences: []string{"case-api"}}
	for _, invalid := range []ax.Client{
		{ID: "public", Public: true, Scopes: client.Scopes, Audiences: client.Audiences},
		{ID: "logout", LogoutRedirectURIs: []string{"https://rp.example/logout"}, Scopes: client.Scopes, Audiences: client.Audiences},
		{ID: "backchannel", BackChannelLogoutURI: "https://rp.example/end", Scopes: client.Scopes, Audiences: client.Audiences},
	} {
		invalid.GrantTypes = []ax.GrantType{ax.GrantTypeClientCredentials}
		if _, err := l.SaveClient(ctx, invalid); !errors.Is(err, ax.ErrInvalid) {
			t.Errorf("%s without redirect: %v", invalid.ID, err)
		}
	}
	view, err := l.SaveClient(ctx, client)
	if err != nil {
		t.Fatalf("SaveClient: %v", err)
	}
	access := ax.Access{Subject: "alice", ClientID: client.ID, Audience: "case-api", Scopes: client.Scopes}
	if err := l.BeginAccess(ctx, "interaction", "session", "proof", "query", now, access, "https://rp.example/cb"); !errors.Is(err, ax.ErrDenied) {
		t.Errorf("client without redirect entered browser flow: %v", err)
	}

	// Wrong audience rejected by Client.
	if ok, err := l.PublishService(ctx, ledger.ServiceIssue{AccessHash: "st-bad-aud", Identity: ax.ServiceIdentity{ClientID: "svc-a", Audience: "other-api", Scopes: []string{"case.read"}}, TTL: 10 * time.Minute}); !errors.Is(err, ax.ErrDenied) || ok {
		t.Fatalf("PublishService wrong aud = (%v, %v), want (false, ErrDenied)", ok, err)
	}

	// Valid service token issuance + Committed check + outbox event.
	ok, err := l.PublishService(ctx, ledger.ServiceIssue{AccessHash: "st-1", Identity: ax.ServiceIdentity{ClientID: "svc-a", Audience: "case-api", Scopes: []string{"case.read"}}, TTL: 10 * time.Minute})
	if err != nil || !ok {
		t.Fatalf("PublishService st-1 = (%v, %v)", ok, err)
	}
	committed, err := l.Committed(ctx, "service_token", "st-1")
	if err != nil || !committed {
		t.Fatalf("Committed(service_token, st-1) = (%v, %v)", committed, err)
	}

	var events []ax.Event
	if _, err := l.DeliverEvents(ctx, 10, func(_ context.Context, evt ax.Event) error {
		events = append(events, evt)
		return nil
	}); err != nil {
		t.Fatalf("DeliverEvents: %v", err)
	}
	if len(events) != 1 || events[0].Kind != ax.EventServiceTokenIssued || events[0].Reference != "st-1" {
		t.Fatalf("events = %+v, want single service_token.issued for st-1", events)
	}

	// Exact clock boundary: valid at expires-1ns, expired at expires.
	now = now.Add(10*time.Minute - time.Nanosecond)
	body, exp, err := l.InspectServiceToken(ctx, "st-1")
	if err != nil || body.ClientID == "" || exp.IsZero() {
		t.Fatalf("InspectServiceToken at expires-1ns = (%v, %v, %v)", body, exp, err)
	}
	now = now.Add(time.Nanosecond)
	body, _, err = l.InspectServiceToken(ctx, "st-1")
	if err != nil || body.ClientID != "" {
		t.Fatalf("InspectServiceToken at exact expiry = (%v, %v), want nil", body, err)
	}

	// Cleanup physically removes expired st/ record.
	removed, err := l.Cleanup(ctx, 10)
	if err != nil || removed != 1 {
		t.Fatalf("Cleanup = (%d, %v), want (1, nil)", removed, err)
	}

	// Second token: disabling client immediately invalidates it.
	if ok, err := l.PublishService(ctx, ledger.ServiceIssue{AccessHash: "st-2", Identity: ax.ServiceIdentity{ClientID: "svc-a", Audience: "case-api", Scopes: []string{"case.read"}}, TTL: 10 * time.Minute}); err != nil || !ok {
		t.Fatalf("PublishService st-2 = (%v, %v)", ok, err)
	}
	view.Enabled = false
	if _, err := l.SaveClient(ctx, view); err != nil {
		t.Fatalf("disable client: %v", err)
	}
	if body, _, err := l.InspectServiceToken(ctx, "st-2"); err != nil || body.ClientID != "" {
		t.Fatalf("InspectServiceToken after client disable = (%v, %v), want nil", body, err)
	}

	// Third token (no Client): owner-checked RevokeServiceToken deletes it and emits EventTokenRevoked.
	registerTestClient(t, l, "svc-b", ax.GrantTypeClientCredentials)
	if ok, err := l.PublishService(ctx, ledger.ServiceIssue{AccessHash: "st-3", Identity: ax.ServiceIdentity{ClientID: "svc-b", Audience: "case-api", Scopes: []string{"case.read"}}, TTL: 10 * time.Minute}); err != nil || !ok {
		t.Fatalf("PublishService st-3 = (%v, %v)", ok, err)
	}
	// Non-owner revoke is a no-op.
	if err := l.RevokeServiceToken(ctx, "st-3", "svc-other"); err != nil {
		t.Fatalf("non-owner RevokeServiceToken: %v", err)
	}
	if body, _, err := l.InspectServiceToken(ctx, "st-3"); err != nil || body.ClientID != "svc-b" {
		t.Fatalf("st-3 should survive non-owner revoke, got (%v, %v)", body, err)
	}
	// Owner revoke deletes it.
	if err := l.RevokeServiceToken(ctx, "st-3", "svc-b"); err != nil {
		t.Fatalf("owner RevokeServiceToken: %v", err)
	}
	if body, _, err := l.InspectServiceToken(ctx, "st-3"); err != nil || body.ClientID != "" {
		t.Fatalf("st-3 after owner revoke = (%v, %v), want nil", body, err)
	}
}

func TestClientSecretHashAndOverlapRotation(t *testing.T) {
	secA := "secret-alpha-0123456789abcdef0123456789"
	secB := "secret-bravo-0123456789abcdef0123456789"
	short := "too-short-secret"

	if _, err := ax.HashClientSecret(short); !errors.Is(err, ax.ErrInvalid) {
		t.Fatalf("short secret hash: got %v, want ErrInvalid", err)
	}
	hashA1, err := ax.HashClientSecret(secA)
	if err != nil {
		t.Fatalf("HashClientSecret A1: %v", err)
	}
	hashA2, err := ax.HashClientSecret(secA)
	if err != nil {
		t.Fatalf("HashClientSecret A2: %v", err)
	}
	if hashA1 == hashA2 {
		t.Fatalf("salted hashes for identical secret must differ")
	}
	hashB, err := ax.HashClientSecret(secB)
	if err != nil {
		t.Fatalf("HashClientSecret B: %v", err)
	}

	if !ax.VerifyClientSecret(secA, hashA1) || !ax.VerifyClientSecret(secA, hashA2) {
		t.Fatalf("valid secret rejected")
	}
	if ax.VerifyClientSecret(secB, hashA1) {
		t.Fatalf("wrong secret accepted")
	}
	if ax.VerifyClientSecret(short, hashA1) {
		t.Fatalf("short secret accepted")
	}
	for _, bad := range []string{"", "plain", "s256$bad$hash", hashA1 + "00", "s256$00$00"} {
		if ax.VerifyClientSecret(secA, bad) {
			t.Fatalf("malformed hash %q accepted", bad)
		}
	}

	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	expA := now.Add(time.Hour)
	creds := []ax.ClientSecret{
		{ID: "v1", Hash: hashA1, ExpiresAt: expA},
		{ID: "v2", Hash: hashB},
	}

	// Both valid during overlap window.
	if !ax.VerifyClientSecrets(secA, creds, expA.Add(-time.Nanosecond)) {
		t.Fatalf("secA must be valid 1ns before expiry")
	}
	if !ax.VerifyClientSecrets(secB, creds, expA.Add(-time.Nanosecond)) {
		t.Fatalf("secB must be valid during overlap")
	}
	// Exact A26 boundary: expired when now == ExpiresAt.
	if ax.VerifyClientSecrets(secA, creds, expA) {
		t.Fatalf("secA must be expired at exact ExpiresAt boundary")
	}
	if !ax.VerifyClientSecrets(secB, creds, expA) {
		t.Fatalf("secB with zero ExpiresAt must remain valid")
	}
}

func TestDecoupledClientCredentialsAndDependencies(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	l := ledger.Ledger{Store: memory.New(), Now: func() time.Time { return now }}

	view, err := l.SaveClient(ctx, ax.Client{GrantTypes: []ax.GrantType{ax.GrantTypeAuthorizationCode},
		ID:           "dyn-web",
		Enabled:      true,
		RedirectURIs: []string{"https://app.example.com/cb"},
		Scopes:       []string{"openid", "profile"},
		Audiences:    []string{"api"},
	})
	if err != nil {
		t.Fatalf("SaveClient: %v", err)
	}

	sec1 := "dynamic-secret-one-0123456789abcdef012345"
	sec2 := "dynamic-secret-two-0123456789abcdef012345"
	h1, _ := ax.HashClientSecret(sec1)
	h2, _ := ax.HashClientSecret(sec2)

	// Invalid inputs rejected.
	if err := l.SaveClientSecrets(ctx, "dyn-web", []ax.ClientSecret{{ID: "s1", Hash: "not-a-hash"}}); !errors.Is(err, ax.ErrInvalid) {
		t.Fatalf("invalid hash: got %v, want ErrInvalid", err)
	}
	if err := l.SaveClientSecrets(ctx, "dyn-web", []ax.ClientSecret{{ID: "s1", Hash: h1}, {ID: "s1", Hash: h2}}); !errors.Is(err, ax.ErrDuplicate) {
		t.Fatalf("duplicate secret ID: got %v, want ErrDuplicate", err)
	}

	// Stage 1: save initial secret.
	if err := l.SaveClientSecrets(ctx, "dyn-web", []ax.ClientSecret{{ID: "s1", Hash: h1}}); err != nil {
		t.Fatalf("SaveClientSecrets s1: %v", err)
	}

	// Wire Dependencies directly with Ledger method values.
	deps := protocol.Host{ClientRegistry: l}
	gotView, found, err := deps.ResolveClient(ctx, "dyn-web")
	if err != nil || !found || gotView.ID != "dyn-web" {
		t.Fatalf("ResolveClient = (%+v, %v, %v)", gotView, found, err)
	}
	// Mutating returned slices does not affect stored view.
	gotView.Scopes[0] = "mutated"
	gotView2, _, _ := deps.ResolveClient(ctx, "dyn-web")
	if gotView2.Scopes[0] != "openid" {
		t.Fatalf("ResolveClient did not defensively clone slices")
	}

	if err := deps.VerifyClient(ctx, "dyn-web", sec1); err != nil {
		t.Fatalf("VerifyClient sec1: %v", err)
	}
	if err := deps.VerifyClient(ctx, "dyn-web", sec2); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("VerifyClient sec2 before rotation: got %v, want ErrDenied", err)
	}

	// Stage 2: overlap rotation with s1 expiring in 1h and s2 active.
	if err := l.SaveClientSecrets(ctx, "dyn-web", []ax.ClientSecret{
		{ID: "s1", Hash: h1, ExpiresAt: now.Add(time.Hour)},
		{ID: "s2", Hash: h2},
	}); err != nil {
		t.Fatalf("SaveClientSecrets overlap: %v", err)
	}
	if err := deps.VerifyClient(ctx, "dyn-web", sec1); err != nil {
		t.Fatalf("VerifyClient sec1 during overlap: %v", err)
	}
	if err := deps.VerifyClient(ctx, "dyn-web", sec2); err != nil {
		t.Fatalf("VerifyClient sec2 during overlap: %v", err)
	}

	// Stage 3: clock reaches expiry -> s1 rejected, s2 still works.
	now = now.Add(time.Hour)
	if err := deps.VerifyClient(ctx, "dyn-web", sec1); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("VerifyClient sec1 after expiry: got %v, want ErrDenied", err)
	}
	if err := deps.VerifyClient(ctx, "dyn-web", sec2); err != nil {
		t.Fatalf("VerifyClient sec2 after s1 expiry: %v", err)
	}

	// Disabling client immediately blocks authentication even with valid secret.
	view.Enabled = false
	if _, err := l.SaveClient(ctx, view); err != nil {
		t.Fatalf("disable client: %v", err)
	}
	if err := deps.VerifyClient(ctx, "dyn-web", sec2); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("VerifyClient disabled client: got %v, want ErrDenied", err)
	}

	// Public client is always rejected by VerifyClientSecret.
	if _, err := l.SaveClient(ctx, ax.Client{GrantTypes: []ax.GrantType{ax.GrantTypeAuthorizationCode},
		ID:           "dyn-pub",
		Enabled:      true,
		Public:       true,
		RedirectURIs: []string{"https://app.example.com/cb"},
		Scopes:       []string{"openid"},
		Audiences:    []string{"api"},
	}); err != nil {
		t.Fatalf("SaveClient public: %v", err)
	}
	if err := l.SaveClientSecrets(ctx, "dyn-pub", []ax.ClientSecret{{ID: "s1", Hash: h1}}); err != nil {
		t.Fatalf("SaveClientSecrets public: %v", err)
	}
	if err := deps.VerifyClient(ctx, "dyn-pub", sec1); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("VerifyClient public client: got %v, want ErrDenied", err)
	}

	// Empty slice revokes all secrets.
	view, _, _ = l.LookupClient(ctx, "dyn-web")
	view.Enabled = true
	_, _ = l.SaveClient(ctx, view)
	if err := l.SaveClientSecrets(ctx, "dyn-web", nil); err != nil {
		t.Fatalf("SaveClientSecrets revoke all: %v", err)
	}
	if err := deps.VerifyClient(ctx, "dyn-web", sec2); !errors.Is(err, ax.ErrDenied) {
		t.Fatalf("VerifyClient after revoke all: got %v, want ErrDenied", err)
	}

	// Operational error propagates fail-closed.
	backendDown := errors.New("vault unreachable")
	errDeps := protocol.Host{ClientRegistry: failedRegistry{backendDown}}
	if _, _, err := errDeps.ResolveClient(ctx, "dyn-web"); !errors.Is(err, backendDown) {
		t.Fatalf("ResolveClient operational error: got %v", err)
	}
	if err := errDeps.VerifyClient(ctx, "dyn-web", sec1); !errors.Is(err, backendDown) {
		t.Fatalf("VerifyClient operational error: got %v", err)
	}

	// Cancelled context fails fast.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := deps.VerifyClient(cctx, "dyn-web", sec1); !errors.Is(err, context.Canceled) {
		t.Fatalf("VerifyClient cancelled: got %v", err)
	}
}

type failedRegistry struct{ err error }

func (r failedRegistry) Client(context.Context, ax.ClientID) (ax.Client, error) {
	return ax.Client{}, r.err
}
func (r failedRegistry) VerifySecret(context.Context, ax.ClientID, string) error { return r.err }
