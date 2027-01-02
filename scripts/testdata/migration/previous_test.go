// Exercised with both v0.9 and v0.10 hosts. Only the three API bindings differ.
package consumer

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"testing"

	galadb "github.com/apus-run/gala/components/db"
	"gorm.io/driver/sqlite"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/contrib/oidcclient"
)

func TestPreviousHost(t *testing.T) {
	ctx := t.Context()
	phase := os.Getenv("AX_PHASE")
	if phase != "seed" && phase != "before" && phase != "recover" {
		t.Fatal("run the migration script in an isolated directory")
	}
	p, err := galadb.NewDB(sqlite.Open("old.db"))
	check(t, err)
	defer p.Close()
	s := openPrevious(t, p)
	admin, err := ax.NewAdmin(issuer, s)
	check(t, err)
	l := localState{admin, s}
	if phase == "seed" {
		check(t, s.Migrate(ctx))
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		check(t, err)
		state := handoff{Secret: rand.Text() + rand.Text(), Protocol: rand.Text() + rand.Text(), SigningKey: x509.MarshalPKCS1PrivateKey(key)}
		client, err := admin.SaveClient(ctx, registration())
		check(t, err)
		state.Revision = client.Revision
		hash, err := ax.HashClientSecret(state.Secret)
		check(t, err)
		check(t, admin.SaveClientSecrets(ctx, "web", []ax.ClientSecret{{ID: "key", Hash: hash}}))
		disabled := registration()
		disabled.ID = "disabled"
		disabled.Enabled = false
		_, err = admin.SaveClient(ctx, disabled)
		check(t, err)
		check(t, admin.SetSubjectEnabled(ctx, "disabled", false))
		links := oidcclient.StoreLinker{Store: s}
		check(t, links.Link(ctx, oidcclient.ExternalIdentity{Issuer: "https://upstream.example", Subject: "account"}, "alice"))
		check(t, admin.Consents().Save(ctx, ax.ConsentKey{Subject: "alice", ClientID: "web", ClientRevision: client.Revision, Audience: "api"}, ax.RememberedConsent{Scopes: []string{"read"}}))
		h := newHost(t, l, state, "alice")
		state.Old = h.issue(t)
		h.active(t, state.Old, true)
		// Leave a committed receipt and a released event for the next process.
		retry := errors.New("redeliver")
		_, err = ordered(admin)(ctx, 1, func(c context.Context, e ax.Event) error {
			state.EventID = e.ID
			check(t, ax.UpdateOnce(c, s, e.ID, func(tx ax.Tx) error { return tx.StateTx().Set(c, "effect/"+e.ID, []byte("once")) }))
			return retry
		})
		if !errors.Is(err, retry) || state.EventID == "" {
			t.Fatalf("stage delivery: %v", err)
		}
		data, err := json.Marshal(state)
		check(t, err)
		check(t, os.WriteFile("state.json", data, 0600))
		check(t, ax.Checkpoint(ctx, s, "", "frozen"))
		return
	}
	var state handoff
	data, err := os.ReadFile("state.json")
	check(t, err)
	check(t, json.Unmarshal(data, &state))
	h := newHost(t, l, state, "alice")
	if phase == "before" {
		check(t, ax.Ready(ctx, s, "frozen"))
		h.active(t, state.Old, true)
		check(t, ax.Checkpoint(ctx, s, "frozen", "retired"))
		return
	}
	check(t, ax.Ready(ctx, s, "new-frozen"))
	if err := ax.Ready(ctx, s, "frozen"); !errors.Is(err, ax.ErrConflict) {
		t.Fatalf("stale checkpoint: %v", err)
	}
	data, err = ax.Get(ctx, s, "effect/cutover")
	if err != nil || string(data) != "accepted" {
		t.Fatalf("latest effect lost: %v", err)
	}
	h.active(t, state.Old, false)
	h.active(t, state.New, false)
	check(t, ax.UpdateOnce(ctx, s, state.EventID, func(ax.Tx) error { return errors.New("lost receipt") }))
	calls := 0
	for range 2 {
		check(t, admin.RetryLogout(ctx, "active", countEnd(&calls)))
	}
	events := 0
	_, err = ordered(admin)(ctx, 100, func(_ context.Context, e ax.Event) error {
		if e.Kind == ax.EventSessionEnded && e.Reference == "active" {
			events++
		}
		return nil
	})
	check(t, err)
	if events != 1 || calls != 1 {
		t.Fatalf("logout events=%d effects=%d", events, calls)
	}
	t.Logf("administrative logout: events=%d effects=%d", events, calls)
	h.session = "fresh"
	h.active(t, h.issue(t), true)
}
