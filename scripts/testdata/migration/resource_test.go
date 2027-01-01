package providercheck_test

import (
	"encoding/json"
	"net/url"
	"os"
	"testing"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/db"
	"github.com/apus-run/authxly/storage/kv"
	galadb "github.com/apus-run/gala/components/db"
	"gorm.io/driver/sqlite"
)

type resourceState struct {
	Default, Access, Revoked, Refresh, Code, Verifier, Device string
	Interaction                                               ax.InteractionID
}

func TestResourceCutover(t *testing.T) {
	phase := os.Getenv("AX_RESOURCE_PHASE")
	if phase == "" {
		t.Skip("run check_consumer.py --preview")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	provider, err := galadb.NewDB(sqlite.Open("handoff.db"))
	must(err)
	defer provider.Close()
	store, err := db.New(provider)
	must(err)
	cfg := resourceConfig(t, kv.Namespace(store, "resource-cutover"))
	enableResources(&cfg)
	h := mountResources(t, cfg, nil)
	var state resourceState
	const file = "resource-state.json"
	if phase != "baseline" {
		raw, err := os.ReadFile(file)
		must(err)
		must(json.Unmarshal(raw, &state))
		h.introspect(t, state.Default, primaryAPI, true)
	}
	issue := func(audience string) map[string]any {
		q, verifier := resourceQuery(audience)
		u, cookie := h.start(t, q, audience, false)
		code := h.approve(t, h.prompt(t, u, cookie), cookie, audience, false)
		return h.post(t, "/token", "app", audience, redeemResource(code, verifier), 200)
	}
	switch phase {
	case "baseline":
		state.Default = issue("")["access_token"].(string)
	case "enabled":
		issued := issue(secondAPI)
		state.Access = issued["access_token"].(string)
		state.Refresh = issued["refresh_token"].(string)
		state.Revoked = issue(secondAPI)["access_token"].(string)
		h.introspect(t, state.Revoked, secondAPI, true)
		h.post(t, "/revoke", "app", "", url.Values{"token": {state.Revoked}}, 200)
		h.introspect(t, state.Revoked, secondAPI, false)
		q, verifier := resourceQuery(secondAPI)
		u, cookie := h.start(t, q, secondAPI, false)
		state.Code = h.approve(t, h.prompt(t, u, cookie), cookie, secondAPI, false)
		state.Verifier = verifier
		u, cookie = h.start(t, q, secondAPI, false)
		state.Interaction = h.prompt(t, u, cookie).ID
		device := h.post(t, "/device/authorize", "app", "", url.Values{"scope": {"read"}, "resource": {secondAPI}}, 200)
		state.Device = device["user_code"].(string)
	case "rollback", "patch", "restored":
		h.introspect(t, state.Revoked, secondAPI, false)
		h.introspect(t, state.Access, secondAPI, true)
		h.introspect(t, issue("")["access_token"].(string), primaryAPI, true)
		_, err := h.authority.Interactions().Get(t.Context(), state.Interaction)
		_, found, deviceErr := h.devices.Lookup(t.Context(), state.Device)
		code := redeemResource(state.Code, state.Verifier)
		refresh := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {state.Refresh}}
		if phase == "rollback" {
			if !ax.IsDenied(err) || !ax.IsDenied(deviceErr) || found {
				t.Fatal("unexpected rollback interaction", err, deviceErr)
			}
			for _, v := range []url.Values{code, refresh} {
				if h.post(t, "/token", "app", "", v, 400)["error"] != "invalid_grant" {
					t.Fatal("rollback accepted another resource")
				}
			}
		} else {
			must(err)
			must(deviceErr)
			if !found {
				t.Fatal("missing device")
			}
			if phase == "patch" {
				h.introspect(t, issue(secondAPI)["access_token"].(string), secondAPI, true)
				return
			}
			for _, v := range []url.Values{code, refresh} {
				out := h.post(t, "/token", "app", secondAPI, v, 200)
				h.introspect(t, out["access_token"].(string), secondAPI, true)
			}
		}
		return
	default:
		t.Fatal("unknown resource phase", phase)
	}
	raw, err := json.Marshal(state)
	must(err)
	must(os.WriteFile(file, raw, 0600))
}
