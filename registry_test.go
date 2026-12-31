package authxly_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/storage/memory"
)

func TestClientRegistry(t *testing.T) {
	ctx := t.Context()
	db := ledger.Ledger{Store: memory.New()}
	client := ax.Client{ID: "job", Revision: "v1", Enabled: true, Scopes: []string{"read"}, Audiences: []string{"api"}}
	const secret = "fixture-credential-0123456789abcdef"
	if _, err := ax.NewStaticClients(ax.StaticClient{Client: client, Secret: secret}); err == nil {
		t.Fatal("missing grant list")
	}
	client.GrantTypes = []ax.GrantType{ax.GrantTypeClientCredentials}
	reg, err := ax.NewStaticClients(ax.StaticClient{Client: client, Secret: secret})
	if err != nil {
		t.Fatal(err)
	}
	client.Revision = ""
	if _, err := db.SaveClient(ctx, client); err != nil {
		t.Fatal(err)
	}
	hash, err := ax.HashClientSecret(secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveClientSecrets(ctx, "job", []ax.ClientSecret{{ID: "current", Hash: hash}}); err != nil {
		t.Fatal(err)
	}
	client.Scopes[0] = "modified"
	for _, r := range []ax.ClientRegistry{reg, db} {
		got, err := r.Client(ctx, "job")
		if err != nil {
			t.Fatal(err)
		}
		got.Scopes[0] = "modified"
		got.GrantTypes[0] = ax.GrantTypeTokenExchange
		got, err = r.Client(ctx, "job")
		if err != nil || !got.Allows(ax.GrantTypeClientCredentials, "api", []string{"read"}) || got.Allows(ax.GrantTypeTokenExchange, "api", []string{"read"}) {
			t.Fatalf("registry snapshot: %v %v", got, err)
		}
		if err := r.VerifySecret(ctx, "job", secret); err != nil {
			t.Fatal(err)
		}
		if err := r.VerifySecret(ctx, "job", "bad"); !errors.Is(err, ax.ErrDenied) {
			t.Fatal("wrong secret accepted")
		}
		if _, err := r.Client(ctx, "missing"); !errors.Is(err, ax.ErrNotFound) {
			t.Fatal("unknown client", err)
		}
	}
}

func registerTestClient(t *testing.T, l ledger.Ledger, id string, grantTypes ...ax.GrantType) ax.Client {
	t.Helper()
	if old, ok, err := l.LookupClient(t.Context(), id); err != nil {
		t.Fatal(err)
	} else if ok {
		return old
	}
	c, err := l.SaveClient(t.Context(), ax.Client{
		ID: ax.ClientID(id), Enabled: true, GrantTypes: grantTypes, Audiences: []string{"api", "case-api"},
		Scopes:       []string{"read", "case.read", "openid", "offline_access"},
		RedirectURIs: []string{"https://app.example.com/cb", "https://app.example/callback", "https://a.example/cb", "https://b.example/cb", "https://rp-admin.example/cb"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestTypedGrantIsAuthoritative(t *testing.T) {
	ctx := t.Context()
	l := ledger.Ledger{Store: memory.New(), Issuer: "https://issuer.example"}
	client := registerTestClient(t, l, "app", ax.GrantTypeAuthorizationCode, ax.GrantTypeRefreshToken)
	a := ax.Access{ClientID: "app", Subject: "alice", Audience: "api", Scopes: []string{"openid", "read"}}
	if err := l.BeginAccess(ctx, "pending", "sid", "proof", "query", time.Now(), a, "https://app.example/callback"); err != nil {
		t.Fatal(err)
	}
	a.Scopes[1] = "changed"
	// Codec data is opaque and may never replace the verified grant.
	aux := []byte(`{"Subject":"other","Audience":"wrong","Scopes":["extra"]}`)
	if ok, err := l.Approve(ctx, "code", "sid", aux, "pending"); err != nil || !ok {
		t.Fatal(err)
	}
	g, _, err := l.CodeGrant(ctx, "code")
	if err != nil || g.Subject != "alice" || g.Audience != "api" || g.ClientRevision != client.Revision || g.ID != "code" || g.GrantType != ax.GrantTypeAuthorizationCode || !slices.Equal(g.Scopes, []string{"openid", "read"}) {
		t.Fatalf("wrong grant: %+v %v", g, err)
	}
	if ok, err := l.PublishWithRefresh(ctx, ledger.RefreshIssue{GrantID: "code", SessionRef: "sid", AccessHash: "at", FamilyID: "family", RefreshHash: "rt", TTL: time.Hour}); !ok || err != nil {
		t.Fatal(err)
	}
	rotation := ledger.Rotation{ClientID: "app", RefreshHash: "rt", NextRefreshHash: "next", AccessHash: "new", TTL: time.Hour}
	for _, invalid := range [][]string{{}, {"read", "read"}, {"extra"}} {
		rotation.Scopes = invalid
		if _, ok, err := l.RotateRefresh(ctx, rotation); ok || !errors.Is(err, ax.ErrDenied) {
			t.Fatal("invalid scopes accepted", invalid, err)
		}
	}
	rotation.Scopes = []string{"read"}
	if _, ok, err := l.RotateRefresh(ctx, rotation); !ok || err != nil {
		t.Fatal(err)
	}
	at, err := l.InspectAccessToken(ctx, "new")
	if err != nil || at.FamilyID != "family" || at.ID != "code" || at.Subject != "alice" || !slices.Equal(at.Scopes, []string{"read"}) {
		t.Fatal("wrong effective access", at, err)
	}
}

func TestGrantTypesAreExplicit(t *testing.T) {
	ctx := t.Context()
	l := ledger.Ledger{Store: memory.New()}
	c := registerTestClient(t, l, "app", ax.GrantTypeAuthorizationCode)
	for _, kinds := range [][]ax.GrantType{nil, {"unknown"}, {ax.GrantTypeRefreshToken}, {ax.GrantTypeAuthorizationCode, ax.GrantTypeAuthorizationCode}} {
		c.GrantTypes = kinds
		if _, err := l.SaveClient(ctx, c); !errors.Is(err, ax.ErrInvalid) {
			t.Fatal("invalid registration accepted", kinds)
		}
	}
	a := ax.Access{ClientID: "app", Subject: "alice", Audience: "api", Scopes: []string{"read"}}
	if ok, err := l.ApproveSilent(ctx, "code", "sid", []byte("codec"), a, "https://app.example/callback"); !ok || err != nil {
		t.Fatal(err)
	}
	if ok, err := l.PublishWithRefresh(ctx, ledger.RefreshIssue{GrantID: "code", SessionRef: "sid", AccessHash: "at", FamilyID: "family", RefreshHash: "rt", TTL: time.Hour}); ok || !errors.Is(err, ax.ErrDenied) {
		t.Fatal("refresh permission ignored")
	}
	if ok, err := l.Publish(ctx, "code", "sid", "at"); !ok || err != nil {
		t.Fatal("denied refresh consumed code")
	}
	if ok, err := l.PublishExchange(ctx, ledger.ExchangeIssue{SubjectTokenHash: "at", GrantID: "g", SessionRef: "sid", AccessHash: "ex", ClientID: "app", Subject: "alice", Audience: "api", Scopes: a.Scopes, TTL: time.Minute}); ok.Issued || err != nil {
		t.Fatal("unauthorized exchange", err)
	}
	if ok, err := l.PublishService(ctx, ledger.ServiceIssue{AccessHash: "machine", Identity: ax.ServiceIdentity{ClientID: "app", Audience: "api", Scopes: a.Scopes}, TTL: time.Minute}); ok || !errors.Is(err, ax.ErrDenied) {
		t.Fatal("unauthorized service grant", err)
	}
	if err := l.BeginDevice(ctx, "device", "BCDF-GHJK", c, "api", a.Scopes, time.Minute, time.Second); !errors.Is(err, ax.ErrDenied) {
		t.Fatal("unauthorized device grant", err)
	}
}

// Registries that do not supply epochs retain their revision-only behavior.
type revisionOnly struct{ ax.ClientRegistry }

func (r revisionOnly) Client(ctx context.Context, id ax.ClientID) (ax.Client, error) {
	v, err := r.ClientRegistry.Client(ctx, id)
	v.SecurityEpoch = ""
	return v, err
}

func TestExternalRegistryRevision(t *testing.T) {
	ctx := t.Context()
	dir := ledger.Ledger{Store: memory.New()}
	client := registerTestClient(t, dir, "web", ax.GrantTypeAuthorizationCode, ax.GrantTypeRefreshToken, ax.GrantTypeTokenExchange)
	db := ledger.Ledger{Store: memory.New(), Registry: revisionOnly{dir}}
	now := time.Now()
	a := ax.Access{ClientID: "web", Subject: "alice", Audience: "api", Scopes: []string{"read"}}
	const cb = "https://app.example/callback"
	if err := db.BeginLogin(ctx, "login", "browser", client, "api", "q", false, nil, now); err != nil {
		t.Fatal(err)
	}
	if _, err := db.PushAuthRequest(ctx, "par", client, "q", time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := db.BeginAccess(ctx, "pending", "sid", "proof", "query", now, a, cb); err != nil {
		t.Fatal(err)
	}
	if ok, err := db.ApproveSilent(ctx, "code", "sid", nil, a, cb); err != nil || !ok {
		t.Fatal("silent", err)
	}
	if ok, err := db.PublishWithRefresh(ctx, ledger.RefreshIssue{GrantID: "code", SessionRef: "sid", AccessHash: "at", FamilyID: "family", RefreshHash: "rt", TTL: time.Hour}); err != nil || !ok {
		t.Fatal("refresh", err)
	}
	if live, err := db.InspectAccessToken(ctx, "at"); err != nil || live.ClientRevision != client.Revision {
		t.Fatal("initial revision", err)
	}
	detached := ledger.Ledger{Store: db.Store}
	if token, err := detached.InspectAccessToken(ctx, "at"); err != nil || token.ID != "" {
		t.Error("accepted grant without its external directory", err)
	}
	if rg, _, err := detached.InspectRefreshToken(ctx, "rt"); err != nil || rg.FamilyID != "" {
		t.Error("accepted refresh without its external directory", err)
	}
	a.ClientRevision = client.Revision
	if _, err := dir.SaveClient(ctx, client); err != nil {
		t.Fatal(err)
	}
	if ok, err := db.PublishExchange(ctx, ledger.ExchangeIssue{
		SubjectTokenHash: "at", GrantID: "exchange", SessionRef: "sid", ClientID: "web", Subject: "alice",
		ClientRevision: client.Revision, Audience: "api", Scopes: a.Scopes, AccessHash: "ex", TTL: time.Minute,
	}); ok.Issued || err != nil {
		t.Fatal("exchange accepted an old registration", err)
	}
	if ok, err := db.ApproveSilent(ctx, "old-consent", "sid", nil, a, cb); ok || err != nil {
		t.Fatal("silent approval accepted an old registration", err)
	}
	if _, ok, err := db.PeekLogin(ctx, "login", "browser"); err != nil || ok {
		t.Fatal("stale login", err)
	}
	if _, ok, err := db.ConsumeAuthRequest(ctx, "par", client); err != nil || ok {
		t.Fatal("stale PAR", err)
	}
	if dest, err := db.Deny(ctx, "pending", "sid", "proof", cb, "state"); dest != "" || !errors.Is(err, ax.ErrDenied) {
		t.Error("stale denial redirected", err)
	}
	if ok, err := db.Approve(ctx, "stale", "sid", nil, "pending"); err != nil || ok {
		t.Fatal("stale approval", err)
	}
	if token, err := db.InspectAccessToken(ctx, "at"); err != nil || token.ID != "" {
		t.Fatal("stale access", err)
	}
	if _, ok, err := db.RotateRefresh(ctx, ledger.Rotation{ClientID: "web", RefreshHash: "rt", NextRefreshHash: "rt2", AccessHash: "at2", TTL: time.Hour}); err != nil || ok {
		t.Fatal("stale rotation", err)
	}
}

func TestRequestRegistrationRevision(t *testing.T) {
	for _, mode := range []string{"local", "external"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			dir := ledger.Ledger{Store: memory.New()}
			db := dir
			if mode == "external" {
				db = ledger.Ledger{Store: memory.New(), Registry: dir}
			}
			old := registerTestClient(t, dir, "web", ax.GrantTypeAuthorizationCode, ax.GrantTypeDeviceCode)
			current, err := dir.SaveClient(ctx, old)
			if err != nil {
				t.Fatal(err)
			}
			if err := db.BeginLogin(ctx, "login", "browser", old, "api", "q", false, nil, time.Now()); !errors.Is(err, ax.ErrDenied) {
				t.Fatal("stale login", err)
			}
			if _, err := db.PushAuthRequest(ctx, "par", old, "q", time.Minute); !errors.Is(err, ax.ErrDenied) {
				t.Fatal("stale PAR", err)
			}
			if err := db.BeginDevice(ctx, "device", "BCDF-GHJK", old, "api", []string{"read"}, time.Minute, time.Second); !errors.Is(err, ax.ErrDenied) {
				t.Fatal("stale device", err)
			}
			if _, err := db.PushAuthRequest(ctx, "par", current, "q", time.Minute); err != nil {
				t.Fatal(err)
			}
			if _, ok, err := db.ConsumeAuthRequest(ctx, "par", old); err != nil || ok {
				t.Fatal("consumed PAR with stale registration", err)
			}
			if q, ok, err := db.ConsumeAuthRequest(ctx, "par", current); err != nil || !ok || q != "q" {
				t.Fatal("current PAR unavailable", err)
			}
		})
	}
}

func TestApproveScopes(t *testing.T) {
	ctx := t.Context()
	l := ledger.Ledger{Store: memory.New()}
	registerTestClient(t, l, "app", ax.GrantTypeAuthorizationCode, ax.GrantTypeRefreshToken)
	a := ax.Access{ClientID: "app", Subject: "alice", Audience: "api", Scopes: []string{"openid", "read"}}
	if err := l.BeginAccess(ctx, "id", "sid", "proof", "query", time.Now(), a, "https://app.example/callback"); err != nil {
		t.Fatal(err)
	}
	for _, scopes := range [][]string{nil, {}, {"read"}, {"openid", "openid"}, {"openid", "case.read"}} {
		if ok, err := l.ApproveScopes(ctx, "code", "sid", nil, "id", scopes); ok || !ax.IsDenied(err) {
			t.Errorf("approved %v: %v", scopes, err)
		}
	}
	if ok, err := l.ApproveScopes(ctx, "code", "sid", nil, "id", []string{"openid"}); !ok || err != nil {
		t.Fatal(err)
	}
	g, _, err := l.CodeGrant(ctx, "code")
	if err != nil || !slices.Equal(g.Scopes, []string{"openid"}) {
		t.Fatal(g, err)
	}
}
