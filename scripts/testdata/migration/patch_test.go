package consumer

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	db "github.com/apus-run/authxly/storage/db"
	galadb "github.com/apus-run/gala/components/db"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// TestPatch runs in three separate processes against one disposable partition.
// The rollback uses the original binary and original observation topology.
func TestPatch(t *testing.T) {
	ctx := t.Context()
	phase := os.Getenv("AX_PHASE")
	if phase == "" {
		t.Fatal("use check_consumer.py --migration")
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	require := func(ok bool, err error) {
		t.Helper()
		check(err)
		if !ok {
			t.Fatal("unexpected result in", phase)
		}
	}
	provider, err := galadb.NewDB(sqlite.Open("patch.db"), &gorm.Config{Logger: logger.Discard})
	check(err)
	defer provider.Close()
	store := db.New(provider)
	const issuer = "https://op.example"
	admin, err := ax.NewAdmin(issuer, store)
	check(err)
	ledger := ax.Ledger{Store: store, Registry: admin.Clients(), Issuer: issuer}
	if phase != "upgrade" {
		ledger.Store = ax.Observer(func(context.Context, ax.Observation) {}).Store(store)
	}
	switch phase {
	case "seed":
		check(store.Migrate(ctx))
		_, err := admin.SaveClient(ctx, ax.Client{ID: "web", Enabled: true,
			GrantTypes: []ax.GrantType{ax.GrantTypeAuthorizationCode, ax.GrantTypeRefreshToken, ax.GrantTypeClientCredentials, ax.GrantTypeTokenExchange},
			Audiences:  []string{"api"}, Scopes: []string{"read"}, RedirectURIs: []string{"https://rp.example/cb"}})
		check(err)
		key, found, err := ledger.ConsentKeyFor(ctx, "alice", "web", "api")
		require(found && key.External == (os.Getenv("AX_BASELINE") == "v0.6.0"), err)
		check(ledger.ConsentStore().Save(ctx, key, ax.RememberedConsent{Scopes: []string{"read"}}))
		access := ax.Access{Subject: "alice", ClientID: "web", Audience: "api", Scopes: []string{"read"}}
		for _, id := range []string{"active", "logout"} {
			require(ledger.ApproveSilent(ctx, id, id, nil, access, "https://rp.example/cb"))
		}
		require(ledger.PublishWithRefresh(ctx, ax.RefreshIssue{GrantID: "active", SessionRef: "active", FamilyID: "family",
			AccessHash: "access", RefreshHash: "refresh", TTL: time.Hour}))
		require(ledger.PublishService(ctx, ax.ServiceIssue{AccessHash: "machine", TTL: time.Hour,
			Identity: ax.ServiceIdentity{ClientID: "web", Audience: "api", Scopes: []string{"read"}}}))
		_, err = ledger.PublishExchange(ctx, ax.ExchangeIssue{GrantID: "legacy", AccessHash: "legacy-at", SessionRef: "active", ClientID: "web", Subject: "alice", Audience: "api", Scopes: []string{"read"}, TTL: time.Hour})
		check(err)
		legacy, err := ledger.InspectAccessToken(ctx, "legacy-at")
		require(legacy.ID == "legacy", err)
		check(admin.RevokeSession(ctx, "logout"))
	case "upgrade":
		legacy, err := ledger.InspectAccessToken(ctx, "legacy-at")
		require(legacy.ID == "legacy", err)
		key, found, err := ledger.ConsentKeyFor(ctx, "alice", "web", "api")
		require(found && !key.External, err)
		consent, found, err := ledger.ConsentStore().Find(ctx, key)
		require(found && consent.Covers([]string{"read"}, time.Now()), err)
		token, err := ledger.InspectAccessToken(ctx, "access")
		require(token.ID == "active", err)
		family, _, err := ledger.InspectRefreshToken(ctx, "refresh")
		require(family.FamilyID == "family", err)
		machine, _, err := ledger.InspectServiceToken(ctx, "machine")
		require(machine.ClientID == "web", err)
		_, rotated, err := ledger.RotateRefresh(ctx, ax.Rotation{ClientID: "web", RefreshHash: "refresh", NextRefreshHash: "next", AccessHash: "fresh", TTL: time.Hour})
		require(rotated, err)
		failure := errors.New("temporary outage")
		worker, err := admin.Worker(ax.WorkerConfig{
			Retry:      ax.RetryPolicy{MaxAttempts: 1, InitialDelay: time.Millisecond},
			EndSession: func(context.Context, string) error { return failure },
			NotifyLogout: func(_ context.Context, j ax.LogoutJob) error {
				require(j.EventID != "" && j.SessionRef == "logout", nil)
				check(os.WriteFile("notification.id", []byte(j.EventID), 0600))
				return failure
			},
		})
		check(err)
		report, err := worker.RunOnce(ctx)
		if !errors.Is(err, failure) || report.Notifications.Failed != 1 || report.Dead != 0 {
			t.Fatal(report, err)
		}
		// Let the scheduled session end become eligible for the old worker.
		time.Sleep(2 * time.Millisecond)
	case "rollback":
		child, err := ledger.InspectAccessToken(ctx, "derived")
		require(child.ID == "", err)
		oldMachine, _, err := ledger.InspectServiceToken(ctx, "rotated-machine")
		require(oldMachine.ClientID == "", err)
		token, err := ledger.InspectAccessToken(ctx, "fresh")
		require(token.ID == "active", err)
		old, _, err := ledger.InspectRefreshToken(ctx, "refresh")
		require(old.FamilyID == "", err)
		next, _, err := ledger.InspectRefreshToken(ctx, "next")
		require(next.FamilyID == "family", err)
		id, err := os.ReadFile("notification.id")
		check(err)
		ends, notifications := 0, 0
		worker, err := admin.Worker(ax.WorkerConfig{
			EndSession: func(_ context.Context, ref string) error {
				require(ref == "logout", nil)
				ends++
				return nil
			},
			NotifyLogout: func(_ context.Context, j ax.LogoutJob) error {
				require(j.SessionRef == "logout" && j.EventID == string(id), nil)
				notifications++
				return nil
			},
		})
		check(err)
		for range 2 {
			_, err = worker.RunOnce(ctx)
			check(err)
		}
		require(ends == 1 && notifications == 1, nil)
		pending, err := admin.LogoutPending(ctx, "logout")
		require(!pending, err)
		jobs, err := ledger.PendingLogoutJobs(ctx)
		require(jobs == 0, err)
	default:
		t.Fatal(phase)
	}
}
