package authxly_test

import (
	"errors"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/storage/memory"
)

func epochFixture(t *testing.T) (*ax.Admin, ledger.Ledger, ax.Client) {
	t.Helper()
	ctx := t.Context()
	l := ledger.Ledger{Store: memory.New(), Issuer: "https://issuer.example"}
	admin, err := ax.NewAdmin(l.Issuer, l.Store)
	if err != nil {
		t.Fatal(err)
	}
	client := registerTestClient(t, l, "web", ax.GrantTypeAuthorizationCode, ax.GrantTypeRefreshToken, ax.GrantTypeClientCredentials)
	seedGrant(t, ctx, l, "req", "code", "sid", "alice", "web", time.Now())
	if ok, err := l.PublishWithRefresh(ctx, ledger.RefreshIssue{GrantID: "code", SessionRef: "sid", FamilyID: "f", AccessHash: "at", RefreshHash: "rt", TTL: time.Hour}); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if ok, err := l.PublishService(ctx, ledger.ServiceIssue{AccessHash: "st", Identity: ax.ServiceIdentity{ClientID: "web", Audience: "api", Scopes: []string{"case.read"}}, TTL: time.Hour}); !ok || err != nil {
		t.Fatal(ok, err)
	}
	return admin, l, client
}

func assertEpoch(t *testing.T, l ledger.Ledger, access, refresh, service bool) {
	t.Helper()
	ctx := t.Context()
	if v, e := l.InspectAccessToken(ctx, "at"); e != nil || (v.ID != "") != access {
		t.Errorf("access want %v, got %q, %v", access, v.ID, e)
	}
	if v, _, e := l.InspectRefreshToken(ctx, "rt"); e != nil || (v.FamilyID != "") != refresh {
		t.Errorf("refresh want %v, got %q, %v", refresh, v.FamilyID, e)
	}
	if v, _, e := l.InspectServiceToken(ctx, "st"); e != nil || (v.ClientID != "") != service {
		t.Errorf("service want %v, got %q, %v", service, v.ClientID, e)
	}
}
func TestClientEpochMetadata(t *testing.T) {
	a, l, v := epochFixture(t)
	v.Scopes = append(v.Scopes, "more")
	v.RedirectURIs = append(v.RedirectURIs, "https://other.example/cb")
	v.Audiences = append(v.Audiences, "other")
	next, err := a.SaveClient(t.Context(), v)
	if err != nil || v.Revision == next.Revision {
		t.Fatal(next, err)
	}
	assertEpoch(t, l, true, true, true)
}

func TestClientEpochLifecycle(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		change                   func(*ax.Client)
		user, service, permanent bool
	}{
		{"scope", func(v *ax.Client) { v.Scopes = []string{"read", "offline_access"} }, false, false, false},
		{"audience", func(v *ax.Client) { v.Audiences = []string{"other"} }, false, false, false},
		{"redirect", func(v *ax.Client) { v.RedirectURIs = []string{"https://other.example/cb"} }, false, true, false},
		{"service", func(v *ax.Client) {
			v.GrantTypes = []ax.GrantType{ax.GrantTypeAuthorizationCode, ax.GrantTypeRefreshToken}
		}, true, false, false},
		{"disable", func(v *ax.Client) { v.Enabled = false }, false, false, true},
		{"public", func(v *ax.Client) {
			v.Public = true
			v.GrantTypes = []ax.GrantType{ax.GrantTypeAuthorizationCode, ax.GrantTypeRefreshToken}
		}, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, l, v := epochFixture(t)
			if v.SecurityEpoch == "" {
				t.Fatal("missing epoch")
			}
			updated := v
			tc.change(&updated)
			updated.SecurityEpoch = "caller-chosen"
			saved, err := a.SaveClient(t.Context(), updated)
			if err != nil || saved.SecurityEpoch == "caller-chosen" || (saved.SecurityEpoch != v.SecurityEpoch) != tc.permanent {
				t.Fatal(saved, err)
			}
			assertEpoch(t, l, tc.user, tc.user, tc.service)
			v.Revision = saved.Revision
			if _, err := a.SaveClient(t.Context(), v); err != nil {
				t.Fatal(err)
			}
			assertEpoch(t, l, !tc.permanent, !tc.permanent, !tc.permanent)
		})
	}
}

func TestClientEpochRevocation(t *testing.T) {
	a, l, v := epochFixture(t)
	if err := a.RevokeClientGrants(t.Context(), "web"); err != nil {
		t.Fatal(err)
	}
	assertEpoch(t, l, false, false, false)
	after, err := a.Client(t.Context(), "web")
	if err != nil || after.SecurityEpoch == v.SecurityEpoch || after.Revision == v.Revision || !after.Enabled {
		t.Fatal(after, err)
	}
	if _, err := a.SaveClient(t.Context(), v); !errors.Is(err, ax.ErrConflict) {
		t.Fatal("stale write", err)
	}
	if err := a.RevokeClientGrants(t.Context(), "missing"); !errors.Is(err, ax.ErrNotFound) {
		t.Fatal(err)
	}
	if ok, err := l.PublishService(t.Context(), ledger.ServiceIssue{AccessHash: "new", Identity: ax.ServiceIdentity{ClientID: "web", Audience: "api", Scopes: []string{"case.read"}}, TTL: time.Hour}); !ok || err != nil {
		t.Fatal(ok, err)
	}
}
