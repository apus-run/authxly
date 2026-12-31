package authxly_test

import (
	"context"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/storage/kv"
	"github.com/apus-run/authxly/storage/memory"
)

// A separate registry interface reproduces the External flag written by
// older releases when only one side was observed.
type delegatedRegistry struct{ ax.ClientRegistry }

func TestRegistryObserverSwitch(t *testing.T) {
	for _, mode := range []string{"add", "remove", "registry", "legacy"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			const issuer = "https://id.example"
			raw := memory.New()
			obs := ax.Observer(func(context.Context, ax.Observation) {})
			wrapped := obs.Store(obs.Store(raw))
			admin, _ := ax.NewAdmin(issuer, raw)
			l := ledger.Ledger{Issuer: issuer, Store: raw, Registry: admin.Clients()}
			after := l
			switch mode {
			case "add":
				after.Store = wrapped
			case "remove":
				l.Store = wrapped
			case "registry":
				after.Registry = &ledger.Ledger{Store: wrapped}
			case "legacy":
				l.Registry = delegatedRegistry{l.Registry}
			}
			client := registerTestClient(t, l, "web", ax.GrantTypeAuthorizationCode, ax.GrantTypeRefreshToken, ax.GrantTypeClientCredentials)
			seedGrant(t, ctx, l, "pending", "code", "sid", "alice", "web", time.Now())
			if ok, err := l.PublishWithRefresh(ctx, ledger.RefreshIssue{GrantID: "code", SessionRef: "sid", FamilyID: "family", AccessHash: "access", RefreshHash: "refresh", TTL: time.Hour}); !ok || err != nil {
				t.Fatal(ok, err)
			}
			if ok, err := l.PublishService(ctx, ledger.ServiceIssue{AccessHash: "machine", TTL: time.Hour, Identity: ax.ServiceIdentity{ClientID: "web", Audience: "api", Scopes: []string{"read"}}}); !ok || err != nil {
				t.Fatal(ok, err)
			}
			if err := raw.View(ctx, func(r ax.Reader) error {
				g, err := r.Grant(ctx, "code")
				if err == nil && g.External != (mode == "legacy") {
					t.Errorf("incorrect directory marker: %v", g.External)
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			check := func(access, refresh string, want bool) {
				t.Helper()
				if v, e := after.InspectAccessToken(ctx, access); e != nil || (v.ID != "") != want {
					t.Errorf("access active=%v want %v: %v", v.ID != "", want, e)
				}
				if v, _, e := after.InspectRefreshToken(ctx, refresh); e != nil || (v.FamilyID != "") != want {
					t.Errorf("refresh active=%v want %v: %v", v.FamilyID != "", want, e)
				}
				if v, _, e := after.InspectServiceToken(ctx, "machine"); e != nil || (v.ClientID != "") != want {
					t.Errorf("machine active=%v want %v: %v", v.ClientID != "", want, e)
				}
			}
			check("access", "refresh", true)
			if _, ok, err := after.RotateRefresh(ctx, ledger.Rotation{ClientID: "web", RefreshHash: "refresh", NextRefreshHash: "next", AccessHash: "fresh", TTL: time.Hour}); !ok || err != nil {
				t.Fatal("rotation", ok, err)
			}
			if _, err := admin.SaveClient(ctx, client); err != nil {
				t.Fatal(err)
			}
			check("fresh", "next", true)
			if err := admin.RevokeClientGrants(ctx, "web"); err != nil {
				t.Fatal(err)
			}
			check("fresh", "next", false)
			check("access", "refresh", false)
		})
	}
}

func TestRegistryObserverPreservesStoreBoundaries(t *testing.T) {
	for _, kind := range []string{"namespace", "encryption", "separate"} {
		t.Run(kind, func(t *testing.T) {
			raw := memory.New()
			var registry, protocol ax.Store
			switch kind {
			case "namespace":
				registry, protocol = kv.Namespace(raw, "clients"), kv.Namespace(raw, "protocol")
			case "encryption":
				protected, err := kv.Protect(raw, make([]byte, 32))
				if err != nil {
					t.Fatal(err)
				}
				registry, protocol = protected, raw
			case "separate":
				registry, protocol = memory.New(), raw
			}
			obs := ax.Observer(func(context.Context, ax.Observation) {})
			dir := ledger.Ledger{Store: obs.Store(registry)}
			client := registerTestClient(t, dir, "web", ax.GrantTypeClientCredentials)
			l := ledger.Ledger{Registry: dir, Store: obs.Store(protocol)}
			if ok, err := l.PublishService(t.Context(), ledger.ServiceIssue{AccessHash: "machine", TTL: time.Hour, Identity: ax.ServiceIdentity{ClientID: "web", Audience: "api", Scopes: []string{"read"}}}); !ok || err != nil {
				t.Fatal(ok, err)
			}
			if id, _, err := l.InspectServiceToken(t.Context(), "machine"); id.ClientID != "web" || err != nil {
				t.Fatal(id, err)
			}
			client.Audiences = []string{"other-api"}
			if _, err := dir.SaveClient(t.Context(), client); err != nil {
				t.Fatal(err)
			}
			if id, _, err := l.InspectServiceToken(t.Context(), "machine"); id.ClientID != "" || err != nil {
				t.Fatal(id, err)
			}
		})
	}
}

func TestObserverLegacyRememberedConsent(t *testing.T) {
	ctx := t.Context()
	store := memory.New()
	admin, _ := ax.NewAdmin("https://id.example", store)
	current := ledger.Ledger{Registry: admin.Clients(), Store: store}
	client := registerTestClient(t, current, "web", ax.GrantTypeAuthorizationCode)
	old := ledger.Ledger{Store: store, Registry: delegatedRegistry{current.Registry}}
	key, ok, err := old.ConsentKeyFor(ctx, "alice", "web", "api")
	if err != nil || !ok || !key.External {
		t.Fatal(key, ok, err)
	}
	if err := old.ConsentStore().Save(ctx, key, ax.RememberedConsent{Scopes: []string{"read"}}); err != nil {
		t.Fatal(err)
	}
	local, ok, err := current.ConsentKeyFor(ctx, "alice", "web", "api")
	if err != nil || !ok || local.External {
		t.Fatal(local, ok, err)
	}
	for _, l := range []ledger.Ledger{current, {Store: store}} {
		if v, found, e := l.ConsentStore().Find(ctx, local); e != nil || !found || !v.Covers([]string{"read"}, time.Now()) {
			t.Fatal("lost consent", v, found, e)
		}
	}
	if _, err := admin.SaveClient(ctx, client); err != nil {
		t.Fatal(err)
	}
	for _, k := range []ax.ConsentKey{key, local} {
		if _, found, e := current.ConsentStore().Find(ctx, k); e != nil || found {
			t.Fatal("stale consent", found, e)
		}
	}
}
