package oidcclient

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/check"
)

const (
	// BrowserCookieName is the host-only, Secure, HttpOnly browser binding cookie
	// for upstream RP transactions. It is intentionally separate from authxly OP's
	// __Host-ax_bind cookie so RP and OP browser state never collide.
	BrowserCookieName = "__Host-ax_up_bind"

	defaultStateTTL  = 10 * time.Minute
	defaultClockSkew = 30 * time.Second
)

var (
	ErrInvalidConfig    = fmt.Errorf("oidcclient: invalid configuration: %w", ax.ErrInvalid)
	ErrInvalidState     = errors.New("oidcclient: invalid or expired state")
	ErrInvalidCallback  = errors.New("oidcclient: invalid callback request")
	ErrIssuerMismatch   = errors.New("oidcclient: callback issuer mismatch")
	ErrNonceMismatch    = errors.New("oidcclient: id_token nonce mismatch")
	ErrAuthTimeRequired = errors.New("oidcclient: fresh authentication required")
	ErrSubjectMismatch  = errors.New("oidcclient: userinfo subject mismatch")
)

var allowedAsymmetricAlgs = map[string]bool{
	"RS256": true, "RS384": true, "RS512": true,
	"ES256": true, "ES384": true, "ES512": true,
	"PS256": true, "PS384": true, "PS512": true,
	"EdDSA": true,
}

// UpstreamError represents an OAuth2/OIDC error returned by the upstream IdP
// on the callback URL. Code and Description are sanitized for safe logging.
type UpstreamError struct {
	Code        string
	Description string
}

func (e *UpstreamError) Error() string {
	if e.Description == "" {
		return "oidcclient: upstream error: " + e.Code
	}
	return fmt.Sprintf("oidcclient: upstream error: %s (%s)", e.Code, e.Description)
}

// Config configures one upstream OIDC Identity Provider client.
type Config struct {
	// Name is a short identifier for this upstream IdP (e.g. "corp-oidc").
	Name string
	// Issuer is the fixed HTTPS issuer URL of the upstream OIDC provider.
	Issuer string
	// ClientID is the RP client identifier registered at the upstream IdP.
	ClientID string
	// ClientSecret is the confidential client secret. Must be empty when Public is true.
	ClientSecret string
	// Public marks this RP as a public client (no client_secret; S256 PKCE is always enforced).
	Public bool
	// RedirectURI is the exact HTTPS callback URL registered at the upstream IdP.
	RedirectURI string
	// Scopes defaults to ["openid", "profile", "email"]. "openid" is required.
	Scopes []string
	// SupportedSigningAlgs defaults to ["RS256"]. Only asymmetric algorithms are permitted.
	SupportedSigningAlgs []string
	// FetchUserInfo optionally fetches the upstream UserInfo endpoint and verifies
	// that userinfo.sub matches id_token.sub.
	FetchUserInfo bool
	// RequireIssuerParam requires the RFC 9207 `iss` parameter on every callback.
	// Even when false, any `iss` parameter present on the callback is verified.
	RequireIssuerParam bool
	// AuthStyle overrides the OAuth2 token endpoint auth style. Defaults to
	// AuthStyleInHeader for confidential clients and AuthStyleInParams for public clients.
	AuthStyle oauth2.AuthStyle
	// StateTTL defaults to 10 minutes.
	StateTTL time.Duration
	// ClockSkew defaults to 30 seconds.
	ClockSkew time.Duration
	// Store persists one-time upstream login state transactions. Wrap with a
	// dedicated kv.Namespace to isolate RP state from OP state.
	Store ax.Store
	// HTTPClient is used for discovery, JWKS, token exchange, and UserInfo.
	HTTPClient *http.Client
	// Now optionally overrides the wall clock for deterministic tests.
	Now func() time.Time
}

// StartOptions customizes an upstream OIDC login redirect.
type StartOptions struct {
	// InteractionID optionally carries an opaque authxly.FormPrompt.ID
	// so the host can resume an OP authorization flow after upstream login.
	InteractionID string
	// Force sends prompt=login and verifies that id_token auth_time is fresh.
	Force bool
	// MaxAge sends max_age=<seconds> and verifies id_token auth_time freshness.
	MaxAge *time.Duration
}

// UpstreamIdentity holds the verified identity assertions from an upstream IdP.
// External (Issuer, Subject) is the sole stable identity key; Email is strictly
// informational and MUST NOT be used to auto-merge local accounts.
type UpstreamIdentity struct {
	Provider      string
	External      ExternalIdentity
	AuthTime      time.Time
	Email         string
	EmailVerified *bool
	Name          string
}

// CallbackResult is returned after a verified upstream OIDC callback.
type CallbackResult struct {
	Identity      UpstreamIdentity
	InteractionID string
}

// Client is an OIDC Relying Party for a single fixed upstream Identity Provider.
type Client struct {
	name          string
	issuer        string
	provider      *oidc.Provider
	verifier      *oidc.IDTokenVerifier
	oauth2Cfg     oauth2.Config
	store         ax.Store
	httpClient    *http.Client
	now           func() time.Time
	stateTTL      time.Duration
	clockSkew     time.Duration
	fetchUserInfo bool
	requireIss    bool
}

type stateRecord struct {
	BrowserHash   string `json:"browser_hash"`
	Nonce         string `json:"nonce"`
	Verifier      string `json:"verifier"`
	InteractionID string `json:"interaction_id,omitempty"`
	Force         bool   `json:"force,omitempty"`
	HasMaxAge     bool   `json:"has_max_age,omitempty"`
	MaxAgeSeconds int64  `json:"max_age_seconds,omitempty"`
	StartedAt     int64  `json:"started_at"`
	ExpiresAt     int64  `json:"expires_at"`
}

// New validates cfg, performs OIDC discovery against the fixed HTTPS Issuer,
// and returns a concurrency-safe upstream OIDC client.
func New(ctx context.Context, cfg Config) (*Client, error) {
	if err := validateConfig(&cfg); err != nil {
		return nil, err
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	algs := slices.Clone(cfg.SupportedSigningAlgs)
	if len(algs) == 0 {
		algs = []string{oidc.RS256}
	}
	scopes := slices.Clone(cfg.Scopes)
	if len(scopes) == 0 {
		scopes = []string{oidc.ScopeOpenID, "profile", "email"}
	}
	stateTTL := cfg.StateTTL
	if stateTTL == 0 {
		stateTTL = defaultStateTTL
	}
	clockSkew := cfg.ClockSkew
	if clockSkew == 0 {
		clockSkew = defaultClockSkew
	}

	p, err := oidc.NewProvider(oidc.ClientContext(ctx, httpClient), cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("oidcclient: discovery failed: %w", err)
	}

	ep := p.Endpoint()
	if cfg.AuthStyle != 0 {
		ep.AuthStyle = cfg.AuthStyle
	} else if cfg.Public {
		ep.AuthStyle = oauth2.AuthStyleInParams
	} else {
		ep.AuthStyle = oauth2.AuthStyleInHeader
	}

	o2 := oauth2.Config{
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		Endpoint:     ep,
		RedirectURL:  cfg.RedirectURI,
		Scopes:       scopes,
	}

	verifier := p.Verifier(&oidc.Config{
		ClientID:             cfg.ClientID,
		SupportedSigningAlgs: algs,
		Now:                  nowFn,
	})

	name := cfg.Name
	if name == "" {
		name = cfg.Issuer
	}

	return &Client{
		name:          name,
		issuer:        cfg.Issuer,
		provider:      p,
		verifier:      verifier,
		oauth2Cfg:     o2,
		store:         cfg.Store,
		httpClient:    httpClient,
		now:           nowFn,
		stateTTL:      stateTTL,
		clockSkew:     clockSkew,
		fetchUserInfo: cfg.FetchUserInfo,
		requireIss:    cfg.RequireIssuerParam,
	}, nil
}

func validateConfig(cfg *Config) error {
	if err := validateHTTPSURL(cfg.Issuer, true); err != nil {
		return fmt.Errorf("%w: issuer: %v", ErrInvalidConfig, err)
	}
	if err := validateHTTPSURL(cfg.RedirectURI, false); err != nil {
		return fmt.Errorf("%w: redirect_uri: %v", ErrInvalidConfig, err)
	}
	if cfg.ClientID == "" {
		return fmt.Errorf("%w: client_id is required", ErrInvalidConfig)
	}
	if cfg.Public && cfg.ClientSecret != "" {
		return fmt.Errorf("%w: public client must not set client_secret", ErrInvalidConfig)
	}
	if !cfg.Public && cfg.ClientSecret == "" {
		return fmt.Errorf("%w: confidential client requires client_secret", ErrInvalidConfig)
	}
	if check.Nil(cfg.Store) {
		return fmt.Errorf("%w: store is required", ErrInvalidConfig)
	}
	if cfg.StateTTL < 0 {
		return fmt.Errorf("%w: state_ttl must be non-negative", ErrInvalidConfig)
	}
	if cfg.ClockSkew < 0 {
		return fmt.Errorf("%w: clock_skew must be non-negative", ErrInvalidConfig)
	}
	if len(cfg.Scopes) > 0 {
		seen := make(map[string]bool, len(cfg.Scopes))
		hasOpenID := false
		for _, s := range cfg.Scopes {
			if s == "" || seen[s] {
				return fmt.Errorf("%w: invalid or duplicate scope %q", ErrInvalidConfig, s)
			}
			seen[s] = true
			if s == oidc.ScopeOpenID {
				hasOpenID = true
			}
		}
		if !hasOpenID {
			return fmt.Errorf("%w: scopes must include %q", ErrInvalidConfig, oidc.ScopeOpenID)
		}
	}
	for _, alg := range cfg.SupportedSigningAlgs {
		if !allowedAsymmetricAlgs[alg] {
			return fmt.Errorf("%w: unsupported signing alg %q", ErrInvalidConfig, alg)
		}
	}
	return nil
}

func validateHTTPSURL(raw string, isIssuer bool) error {
	if raw == "" || strings.ContainsAny(raw, "\r\n\t ") {
		return errors.New("must be a non-empty HTTPS URL")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return errors.New("must be a valid HTTPS URL without userinfo or fragment")
	}
	if isIssuer {
		_, err := ax.ParseIssuer(raw)
		return err
	}
	return nil
}

// StartLogin creates a one-time, browser-bound PKCE + nonce authorization
// transaction in Store and redirects the browser (303) to the upstream IdP.
func (c *Client) StartLogin(w http.ResponseWriter, r *http.Request, opts StartOptions) error {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	browserHash := ensureBrowserCookie(w, r)
	state := randomToken()
	nonce := randomToken()
	verifier := oauth2.GenerateVerifier()

	now := c.now().UTC()
	rec := stateRecord{
		BrowserHash:   browserHash,
		Nonce:         nonce,
		Verifier:      verifier,
		InteractionID: opts.InteractionID,
		Force:         opts.Force,
		StartedAt:     now.Unix(),
		ExpiresAt:     now.Add(c.stateTTL).Unix(),
	}
	authOpts := []oauth2.AuthCodeOption{
		oidc.Nonce(nonce),
		oauth2.S256ChallengeOption(verifier),
	}
	if opts.Force {
		authOpts = append(authOpts, oauth2.SetAuthURLParam("prompt", "login"))
	}
	if opts.MaxAge != nil {
		secs := int64(opts.MaxAge.Seconds())
		if secs < 0 {
			secs = 0
		}
		rec.HasMaxAge = true
		rec.MaxAgeSeconds = secs
		authOpts = append(authOpts, oauth2.SetAuthURLParam("max_age", strconv.FormatInt(secs, 10)))
	}

	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if err := c.store.Update(r.Context(), func(tx ax.Tx) error {
		key := stateKey(state)
		if err := tx.StateTx().Set(r.Context(), key, raw); err != nil {
			return err
		}
		return tx.StateTx().Expire(r.Context(), key, time.Unix(rec.ExpiresAt, 0))
	}); err != nil {
		return err
	}

	target := c.oauth2Cfg.AuthCodeURL(state, authOpts...)
	http.Redirect(w, r, target, http.StatusSeeOther)
	return nil
}

// BeginLogin delegates a login or reauthentication prompt to this upstream OP.
func (c *Client) BeginLogin() func(http.ResponseWriter, *http.Request, ax.FormPrompt) {
	return func(w http.ResponseWriter, r *http.Request, req ax.FormPrompt) {
		err := c.StartLogin(w, r, StartOptions{
			InteractionID: string(req.ID),
			Force:         req.Force,
			MaxAge:        req.MaxAge,
		})
		if err != nil {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("upstream login unavailable"))
		}
	}
}

// CompleteCallback validates the upstream callback, atomically consumes the
// one-time browser-bound state, exchanges the authorization code with PKCE,
// verifies the ID Token (issuer, audience, signature, expiry, nonce, auth_time),
// and optionally verifies UserInfo subject consistency.
func (c *Client) CompleteCallback(w http.ResponseWriter, r *http.Request) (CallbackResult, error) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	if r.Method != http.MethodGet {
		return CallbackResult{}, ErrInvalidCallback
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return CallbackResult{}, ErrInvalidCallback
	}
	for _, k := range []string{"code", "state", "iss", "error", "error_description"} {
		if len(q[k]) > 1 {
			return CallbackResult{}, ErrInvalidCallback
		}
	}
	state := q.Get("state")
	if state == "" {
		return CallbackResult{}, ErrInvalidState
	}
	browserHash, ok := readBrowserCookie(r)
	if !ok {
		return CallbackResult{}, ErrInvalidState
	}

	rec, err := c.consumeState(r.Context(), state, browserHash)
	if err != nil {
		return CallbackResult{}, err
	}

	if errCode := q.Get("error"); errCode != "" {
		return CallbackResult{}, &UpstreamError{
			Code:        sanitizeToken(errCode, 64),
			Description: sanitizeToken(q.Get("error_description"), 200),
		}
	}

	if iss := q.Get("iss"); iss != "" || c.requireIss {
		if iss != c.issuer {
			return CallbackResult{}, ErrIssuerMismatch
		}
	}

	code := q.Get("code")
	if code == "" {
		return CallbackResult{}, ErrInvalidCallback
	}

	ctx := oidc.ClientContext(r.Context(), c.httpClient)
	tok, err := c.oauth2Cfg.Exchange(ctx, code, oauth2.VerifierOption(rec.Verifier))
	if err != nil {
		return CallbackResult{}, fmt.Errorf("oidcclient: token exchange failed: %w", err)
	}

	rawIDToken, ok := tok.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return CallbackResult{}, ErrInvalidCallback
	}

	idToken, err := c.verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return CallbackResult{}, fmt.Errorf("oidcclient: id_token verification failed: %w", err)
	}
	if idToken.Issuer != c.issuer || idToken.Subject == "" {
		return CallbackResult{}, ErrIssuerMismatch
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(rec.Nonce)) != 1 {
		return CallbackResult{}, ErrNonceMismatch
	}

	var claims struct {
		AuthTime      *int64 `json:"auth_time"`
		Name          string `json:"name"`
		Email         string `json:"email"`
		EmailVerified *bool  `json:"email_verified"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return CallbackResult{}, fmt.Errorf("oidcclient: decode id_token claims: %w", err)
	}

	var authTime time.Time
	if claims.AuthTime != nil && *claims.AuthTime > 0 {
		authTime = time.Unix(*claims.AuthTime, 0).UTC()
	}
	if err := c.checkAuthTime(rec, authTime); err != nil {
		return CallbackResult{}, err
	}

	ident := UpstreamIdentity{
		Provider: c.name,
		External: ExternalIdentity{
			Issuer:  idToken.Issuer,
			Subject: idToken.Subject,
		},
		AuthTime:      authTime,
		Email:         claims.Email,
		EmailVerified: claims.EmailVerified,
		Name:          claims.Name,
	}

	if c.fetchUserInfo {
		ui, err := c.provider.UserInfo(ctx, oauth2.StaticTokenSource(tok))
		if err != nil {
			return CallbackResult{}, fmt.Errorf("oidcclient: userinfo request failed: %w", err)
		}
		// SPEC §4.3: Caller MUST compare UserInfo sub against ID Token sub.
		if ui.Subject != idToken.Subject {
			return CallbackResult{}, ErrSubjectMismatch
		}
		var uiClaims struct {
			Name          string `json:"name"`
			Email         string `json:"email"`
			EmailVerified *bool  `json:"email_verified"`
		}
		if err := ui.Claims(&uiClaims); err != nil {
			return CallbackResult{}, fmt.Errorf("oidcclient: decode userinfo claims: %w", err)
		}
		if ident.Name == "" {
			ident.Name = uiClaims.Name
		}
		if ident.Email == "" {
			ident.Email = uiClaims.Email
		}
		if ident.EmailVerified == nil && uiClaims.EmailVerified != nil {
			ident.EmailVerified = uiClaims.EmailVerified
		}
	}

	return CallbackResult{
		Identity:      ident,
		InteractionID: rec.InteractionID,
	}, nil
}

// CallbackHandler wraps CompleteCallback as a standard http.Handler.
// A missing onSuccess reports ErrInvalidConfig to onError (or HTTP 500)
// before any state or authorization code is consumed.
func (c *Client) CallbackHandler(
	onSuccess func(http.ResponseWriter, *http.Request, CallbackResult),
	onError func(http.ResponseWriter, *http.Request, error),
) http.Handler {
	if onSuccess == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
			if onError != nil {
				onError(w, r, ErrInvalidConfig)
				return
			}
			http.Error(w, "upstream login misconfigured", http.StatusInternalServerError)
		})
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res, err := c.CompleteCallback(w, r)
		if err != nil {
			if onError != nil {
				onError(w, r, err)
				return
			}
			status := http.StatusBadRequest
			if errors.Is(err, ax.ErrCommitUnknown) || errors.Is(err, ax.ErrConflict) {
				status = http.StatusServiceUnavailable
			} else if errors.Is(err, ErrInvalidState) {
				status = http.StatusForbidden
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(status)
			_, _ = w.Write([]byte("upstream authentication failed"))
			return
		}
		onSuccess(w, r, res)
	})
}

// Cleanup reclaims expired records in the dedicated upstream store partition.
// Schedule it independently of browser callbacks.
func (c *Client) Cleanup(ctx context.Context, limit int) (int, error) {
	return c.store.DeleteExpired(ctx, c.now(), limit)
}

func (c *Client) consumeState(ctx context.Context, state, browserHash string) (stateRecord, error) {
	key := stateKey(state)
	var rec stateRecord
	err := c.store.Update(ctx, func(tx ax.Tx) error {
		rec = stateRecord{}
		raw, err := tx.State().Get(ctx, key)
		if errors.Is(err, ax.ErrNotFound) {
			return ErrInvalidState
		}
		if err != nil {
			return err
		}
		if err := tx.StateTx().Delete(ctx, key); err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &rec); err != nil {
			return ErrInvalidState
		}
		if subtle.ConstantTimeCompare([]byte(rec.BrowserHash), []byte(browserHash)) != 1 {
			return ErrInvalidState
		}
		// SPEC A26: now == expires_at is immediately expired.
		if c.now().Unix() >= rec.ExpiresAt {
			return ErrInvalidState
		}
		return nil
	})
	if err != nil {
		return stateRecord{}, err
	}
	return rec, nil
}

func (c *Client) checkAuthTime(rec stateRecord, authTime time.Time) error {
	if !rec.Force && !rec.HasMaxAge {
		return nil
	}
	if authTime.IsZero() {
		return ErrAuthTimeRequired
	}
	now := c.now().UTC()
	startedAt := time.Unix(rec.StartedAt, 0).UTC()
	if rec.Force || (rec.HasMaxAge && rec.MaxAgeSeconds == 0) {
		if authTime.Before(startedAt.Add(-c.clockSkew)) {
			return ErrAuthTimeRequired
		}
		return nil
	}
	maxAge := time.Duration(rec.MaxAgeSeconds) * time.Second
	if now.Sub(authTime) > maxAge+c.clockSkew {
		return ErrAuthTimeRequired
	}
	return nil
}

func stateKey(state string) string {
	return "up/" + digest(state)
}

func digest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func randomToken() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func ensureBrowserCookie(w http.ResponseWriter, r *http.Request) string {
	if h, ok := readBrowserCookie(r); ok {
		return h
	}
	val := randomToken()
	http.SetCookie(w, &http.Cookie{
		Name:     BrowserCookieName,
		Value:    val,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	return digest(val)
}

func readBrowserCookie(r *http.Request) (string, bool) {
	c, err := r.Cookie(BrowserCookieName)
	if err != nil || c.Value == "" {
		return "", false
	}
	return digest(c.Value), true
}

func sanitizeToken(s string, maxLen int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > maxLen {
		return s[:maxLen]
	}
	return s
}
