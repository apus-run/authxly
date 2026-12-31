// Package authnly adapts Authnly's session manager to Authxly host session contracts.
package authnly

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	n "github.com/apus-run/authnly/core"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/check"
)

// DefaultCookieName is the default host OP session cookie read by Adapter.
const DefaultCookieName = "op"

// SessionMetadata is persisted in Authnly token metadata to bind a session reference,
// authentication timestamp, and optional reauthentication interaction handle.
type SessionMetadata struct {
	Ref       string    `json:"ref"`
	At        time.Time `json:"at"`
	ReauthFor string    `json:"reauth_for,omitempty"`
	ACR       string    `json:"acr,omitempty"`
	AMR       []string  `json:"amr,omitempty"`
}

// RefIndex maps an Authxly session reference to an Authnly access token value.
// Production multi-instance hosts should provide a shared store (e.g. Redis or SQL).
type RefIndex interface {
	Bind(ctx context.Context, sessionRef string, token n.TokenValue) error
	Lookup(ctx context.Context, sessionRef string) (n.TokenValue, bool, error)
	Delete(ctx context.Context, sessionRef string) error
}

// MemoryRefIndex is a concurrency-safe in-memory RefIndex for tests and single-instance setups.
type MemoryRefIndex struct {
	tokens sync.Map
}

func NewMemoryRefIndex() *MemoryRefIndex { return &MemoryRefIndex{} }

func (m *MemoryRefIndex) Bind(_ context.Context, ref string, token n.TokenValue) error {
	if ref == "" || token == "" {
		return ax.ErrDenied
	}
	m.tokens.Store(ref, token)
	return nil
}

func (m *MemoryRefIndex) Lookup(_ context.Context, ref string) (n.TokenValue, bool, error) {
	v, ok := m.tokens.Load(ref)
	if !ok {
		return "", false, nil
	}
	return v.(n.TokenValue), true, nil
}

func (m *MemoryRefIndex) Delete(_ context.Context, ref string) error {
	m.tokens.Delete(ref)
	return nil
}

// Adapter bridges Authnly's Manager to authxly.Current, authxly.SessionStatus, and EndSession.
type Adapter struct {
	Manager      *n.Manager
	CookieName   string
	ExtractToken func(*http.Request) (n.TokenValue, error)
	Refs         RefIndex
}

var (
	_ ax.Current       = (*Adapter)(nil)
	_ ax.SessionStatus = (*Adapter)(nil)
)

func (a *Adapter) cookieName() string {
	if a != nil && a.CookieName != "" {
		return a.CookieName
	}
	return DefaultCookieName
}

func (a *Adapter) extractToken(r *http.Request) (n.TokenValue, error) {
	if a.ExtractToken != nil {
		return a.ExtractToken(r)
	}
	c, err := r.Cookie(a.cookieName())
	if err != nil || c.Value == "" {
		return "", ax.ErrDenied
	}
	return n.TokenValue(c.Value), nil
}

// Login issues an Authnly session with encoded SessionMetadata and records the ref mapping.
func (a *Adapter) Login(ctx context.Context, subject string, token n.TokenValue, meta SessionMetadata, opts ...n.LoginOption) error {
	if a == nil || a.Manager == nil || a.Refs != nil && check.Nil(a.Refs) {
		return ax.ErrInvalid
	}
	if subject == "" || token == "" || meta.Ref == "" {
		return ax.ErrDenied
	}
	if meta.At.IsZero() {
		meta.At = time.Now().UTC().Truncate(time.Second)
	}
	raw, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	allOpts := append([]n.LoginOption{n.WithMetadata(raw)}, opts...)
	if _, err := a.Manager.Login(ctx, subject, token, allOpts...); err != nil {
		return err
	}
	if a.Refs != nil {
		return a.Refs.Bind(ctx, meta.Ref, token)
	}
	return nil
}

// Current resolves the authenticated host identity from the incoming request.
func (a *Adapter) Current(r *http.Request) (ax.Identity, error) {
	if a == nil || a.Manager == nil {
		return ax.Identity{}, ax.ErrInvalid
	}
	if r == nil {
		return ax.Identity{}, ax.ErrDenied
	}
	tok, err := a.extractToken(r)
	if err != nil || tok == "" {
		return ax.Identity{}, ax.ErrDenied
	}
	info, err := a.Manager.GetTokenState(r.Context(), tok)
	if errors.Is(err, n.ErrTokenNotFound) {
		return ax.Identity{}, ax.ErrDenied
	}
	if err != nil {
		return ax.Identity{}, err
	}
	if info.Kind != n.TokenKindAccess {
		return ax.Identity{}, ax.ErrDenied
	}
	id, ok := n.AuthFromContext(n.WithAuth(r.Context(), n.NewAuthContext(info)))
	if !ok {
		return ax.Identity{}, ax.ErrDenied
	}
	var meta SessionMetadata
	if err := json.Unmarshal(id.Metadata, &meta); err != nil || meta.Ref == "" || meta.At.IsZero() {
		return ax.Identity{}, ax.ErrDenied
	}
	return ax.Identity{
		Subject:            ax.SubjectID(id.LoginID),
		SessionRef:         ax.SessionRef(meta.Ref),
		ReauthenticatedFor: ax.InteractionID(meta.ReauthFor),
		AuthTime:           meta.At,
		ACR:                meta.ACR, AMR: meta.AMR,
	}, nil
}

// Active verifies that sessionRef is still an active access session for subject.
func (a *Adapter) Active(ctx context.Context, sessionRef ax.SessionRef, subject ax.SubjectID) (bool, error) {
	if a == nil || a.Manager == nil || check.Nil(a.Refs) {
		return false, ax.ErrInvalid
	}
	if sessionRef == "" || subject == "" {
		return false, nil
	}
	tok, found, err := a.Refs.Lookup(ctx, string(sessionRef))
	if err != nil {
		return false, err
	}
	if !found {
		return false, nil
	}
	info, err := a.Manager.GetTokenState(ctx, tok)
	if errors.Is(err, n.ErrTokenNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var meta SessionMetadata
	if err := json.Unmarshal(info.Metadata, &meta); err != nil {
		return false, nil
	}
	return meta.Ref == string(sessionRef) && info.Kind == n.TokenKindAccess && info.LoginID == string(subject), nil
}

// EndSession terminates the exact Authnly session referenced by sessionRef.
// It is idempotent: missing or already-terminated sessions succeed without error.
func (a *Adapter) EndSession(ctx context.Context, sessionRef ax.SessionRef) error {
	if a == nil || a.Manager == nil || check.Nil(a.Refs) {
		return ax.ErrInvalid
	}
	if sessionRef == "" {
		return ax.ErrDenied
	}
	tok, found, err := a.Refs.Lookup(ctx, string(sessionRef))
	if err != nil {
		return err
	}
	if !found {
		return nil
	}
	if err := a.Manager.Logout(ctx, tok); err != nil && !errors.Is(err, n.ErrTokenNotFound) {
		return err
	}
	return a.Refs.Delete(ctx, string(sessionRef))
}
