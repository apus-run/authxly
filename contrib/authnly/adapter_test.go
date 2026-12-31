package authnly

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	n "github.com/apus-run/authnly/core"
	"github.com/apus-run/authnly/storage/memory"
	ax "github.com/apus-run/authxly"
)

func TestAdapterLifecycle(t *testing.T) {
	mgr := n.NewManager(memory.NewStore())
	adapter := &Adapter{
		Manager: mgr,
		Refs:    NewMemoryRefIndex(),
	}

	// Missing cookie is denied.
	if _, err := adapter.Current(httptest.NewRequest(http.MethodGet, "/", nil)); err == nil {
		t.Fatal("expected error for missing cookie")
	}

	at := time.Now().UTC().Truncate(time.Second)
	tok := n.TokenValue("tok-1")
	err := adapter.Login(t.Context(), "alice", tok, SessionMetadata{
		Ref:       "ref-1",
		At:        at,
		ReauthFor: "login-handle-1", ACR: "level2", AMR: []string{"otp"},
	})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: DefaultCookieName, Value: string(tok)})
	id, err := adapter.Current(req)
	if err != nil {
		t.Fatal(err)
	}
	if id.Subject != "alice" || id.SessionRef != "ref-1" || id.ReauthenticatedFor != "login-handle-1" || !id.AuthTime.Equal(at) || id.ACR != "level2" || len(id.AMR) != 1 || id.AMR[0] != "otp" {
		t.Fatalf("unexpected identity: %+v", id)
	}

	ok, err := adapter.Active(t.Context(), "ref-1", "alice")
	if err != nil || !ok {
		t.Fatalf("expected active=true, got ok=%v err=%v", ok, err)
	}
	ok, err = adapter.Active(t.Context(), "ref-1", "bob")
	if err != nil || ok {
		t.Fatalf("expected subject mismatch active=false, got ok=%v err=%v", ok, err)
	}

	// EndSession terminates exact session and is idempotent.
	if err := adapter.EndSession(t.Context(), "ref-1"); err != nil {
		t.Fatal(err)
	}
	if err := adapter.EndSession(t.Context(), "ref-1"); err != nil {
		t.Fatalf("expected idempotent EndSession, got %v", err)
	}
	ok, err = adapter.Active(t.Context(), "ref-1", "alice")
	if err != nil || ok {
		t.Fatalf("expected inactive after EndSession, got ok=%v err=%v", ok, err)
	}
	if _, err := adapter.Current(req); err != ax.ErrDenied {
		t.Fatalf("expected ErrDenied after EndSession, got %v", err)
	}
}

func TestMissingManager(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, a := range []*Adapter{nil, {}} {
		if _, err := a.Current(r); !errors.Is(err, ax.ErrInvalid) {
			t.Errorf("missing manager in Current: %v", err)
		}
		if err := a.Login(t.Context(), "alice", n.TokenValue("fixture"), SessionMetadata{Ref: "s"}); !errors.Is(err, ax.ErrInvalid) {
			t.Errorf("missing manager in Login: %v", err)
		}
	}
}

func TestSessionConfiguration(t *testing.T) {
	mgr := n.NewManager(memory.NewStore())
	var nilIndex *MemoryRefIndex
	for _, a := range []*Adapter{nil, {}, {Refs: NewMemoryRefIndex()}, {Manager: mgr}, {Manager: mgr, Refs: nilIndex}} {
		ok, err := a.Active(t.Context(), "s", "alice")
		if ok || !errors.Is(err, ax.ErrInvalid) {
			t.Errorf("misconfigured status: %v, %v", ok, err)
		}
		if err := a.EndSession(t.Context(), "s"); !errors.Is(err, ax.ErrInvalid) {
			t.Errorf("misconfigured end: %v", err)
		}
	}
	a := Adapter{Manager: mgr, Refs: NewMemoryRefIndex()}
	if ok, err := a.Active(t.Context(), "missing", "alice"); ok || err != nil {
		t.Fatalf("missing session: %v %v", ok, err)
	}
}
