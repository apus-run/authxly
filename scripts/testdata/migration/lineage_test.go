package consumer

import (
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

// Only the new host uses the v0.7 API. Old readers cannot traverse a
// derivation chain, so mark descendants revoked before handing back the file.
func TestLineage(t *testing.T) {
	if os.Getenv("AX_PHASE") != "lineage" {
		t.Fatal("use check_consumer.py --migration")
	}
	ctx := t.Context()
	provider, err := galadb.NewDB(sqlite.Open("patch.db"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()
	store := db.New(provider)
	const issuer = "https://op.example"
	admin, err := ax.NewAdmin(issuer, store)
	if err != nil {
		t.Fatal(err)
	}
	l := ax.Ledger{Store: store, Registry: admin.Clients(), Issuer: issuer}
	result, err := l.PublishExchange(ctx, ax.ExchangeIssue{SubjectTokenHash: "legacy-at", GrantID: "child", AccessHash: "derived", SessionRef: "active", ClientID: "web", Subject: "alice", Audience: "api", Scopes: []string{"read"}, TTL: time.Hour})
	if err != nil || !result.Issued {
		t.Fatal(result, err)
	}
	if tok, err := l.InspectAccessToken(ctx, "derived"); err != nil || tok.Parent.GrantID != "legacy" {
		t.Fatal("missing source", err)
	}
	if err := admin.RevokeGrant(ctx, "legacy"); err != nil {
		t.Fatal(err)
	}
	if tok, err := l.InspectAccessToken(ctx, "derived"); err != nil || tok.ID != "" {
		t.Fatal("cascade", err)
	}
	if err := admin.RevokeGrant(ctx, "child"); err != nil {
		t.Fatal(err)
	}
	client, err := admin.SaveClient(ctx, ax.Client{ID: "machine", Enabled: true, GrantTypes: []ax.GrantType{ax.GrantTypeClientCredentials}, Scopes: []string{"read"}, Audiences: []string{"api"}})
	if err != nil {
		t.Fatal(err)
	}
	if issued, err := l.PublishService(ctx, ax.ServiceIssue{AccessHash: "rotated-machine", TTL: time.Hour, Identity: ax.ServiceIdentity{ClientID: "machine", Audience: "api", Scopes: []string{"read"}}}); err != nil || !issued {
		t.Fatal(issued, err)
	}
	client.Scopes = append(client.Scopes, "more")
	if _, err := admin.SaveClient(ctx, client); err != nil {
		t.Fatal(err)
	}
	if svc, _, err := l.InspectServiceToken(ctx, "rotated-machine"); err != nil || svc.ClientID != "machine" {
		t.Fatal("compatible edit", err)
	}
	if err := admin.RevokeClientGrants(ctx, "machine"); err != nil {
		t.Fatal(err)
	}
	if svc, _, err := l.InspectServiceToken(ctx, "rotated-machine"); err != nil || svc.ClientID != "" {
		t.Fatal("client revocation", err)
	}
}
