package fosite

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	ax "github.com/apus-run/authxly"
)

func verifyIDTokenHint(raw, issuer string, keys jose.JSONWebKeySet) (string, string, bool) {
	sig, err := jose.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256, jose.ES256, jose.EdDSA})
	if err != nil || len(sig.Signatures) != 1 {
		return "", "", false
	}
	kid := sig.Signatures[0].Header.KeyID
	alg := sig.Signatures[0].Header.Algorithm
	var payload []byte
	for _, k := range keys.Keys {
		if kid != "" && k.KeyID != kid {
			continue
		}
		if k.Algorithm != "" && alg != k.Algorithm {
			continue
		}
		if b, err := sig.Verify(k.Key); err == nil {
			payload = b
			break
		}
	}
	if payload == nil {
		return "", "", false
	}
	var claims struct {
		Iss string `json:"iss"`
		Sub string `json:"sub"`
		Aud any    `json:"aud"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims.Iss != issuer || claims.Sub == "" {
		return "", "", false
	}
	switch v := claims.Aud.(type) {
	case string:
		if v != "" {
			return v, claims.Sub, true
		}
	case []any:
		if len(v) == 1 {
			if s, ok := v[0].(string); ok && s != "" {
				return s, claims.Sub, true
			}
		}
	}
	return "", "", false
}

// NewLogoutNotifier returns an authxly.NotifyLogout callback that signs an OIDC
// Back-Channel Logout 1.0 logout+jwt token and delivers it via HTTPS POST
// to the client's registered BackChannelLogoutURI. Clients without a configured
// BackChannelLogoutURI are skipped cleanly.
func NewLogoutNotifier(a *ax.Authority, cfg Config, httpClient *http.Client) (ax.NotifyLogout, error) {
	c, h, err := bind(a, cfg)
	if err != nil {
		return nil, err
	}
	if !c.BackChannelLogout || !ax.ValidRedirectURI(c.Issuer, false) {
		return nil, ax.ErrInvalid
	}

	if err := checkKeys(h.KeySet); err != nil {
		return nil, err
	}
	keySet := h.KeySet
	return func(ctx context.Context, job ax.LogoutJob) error {
		if job.ClientID == "" || job.EventID == "" || (job.Subject == "" && job.SID == "") {
			return ax.ErrDenied
		}
		client, found, err := c.resolveClient(ctx, string(job.ClientID))
		if err != nil {
			return err
		}
		if !found || client.BackChannelLogoutURI == "" {
			return ax.ErrNoLogoutTarget
		}
		targetURI := client.BackChannelLogoutURI
		now := time.Now()
		sid := job.SID
		if sid == "" && job.SessionRef != "" {
			sid = ax.SessionID(c.Issuer, string(job.ClientID), string(job.SessionRef))
		}
		claims := ax.BackChannelLogoutClaims{
			Issuer:   c.Issuer,
			Subject:  string(job.Subject),
			Audience: string(job.ClientID),
			IssuedAt: now.Unix(),
			Expires:  now.Add(2 * time.Minute).Unix(),
			JTI:      job.EventID,
			SID:      sid,
			Events:   map[string]any{ax.BackChannelLogoutEventURI: map[string]any{}},
		}
		payload, err := json.Marshal(claims)
		if err != nil {
			return err
		}
		sk, err := ax.ResolveSigningKey(ctx, keySet)
		if err != nil {
			return err
		}
		alg, signKey, kid := jose.SignatureAlgorithm(sk.Algorithm), logoutSigner{ctx, sk}, sk.ID
		signer, err := jose.NewSigner(
			jose.SigningKey{Algorithm: alg, Key: signKey},
			(&jose.SignerOptions{}).WithType("logout+jwt").WithHeader(jose.HeaderKey("kid"), kid),
		)
		if err != nil {
			return err
		}
		obj, err := signer.Sign(payload)
		if err != nil {
			return err
		}
		logoutToken, err := obj.CompactSerialize()
		if err != nil {
			return err
		}
		return ax.DeliverBackChannelHTTP(ctx, httpClient, targetURI, logoutToken)
	}, nil
}

// Bind the native JOSE adapter to this request and this key generation.
type logoutSigner struct {
	ctx context.Context
	key ax.SigningKey
}

func (s logoutSigner) Public() *jose.JSONWebKey {
	return &jose.JSONWebKey{Key: s.key.PublicKey().Public, KeyID: s.key.ID, Algorithm: s.key.Algorithm, Use: "sig"}
}
func (s logoutSigner) Algs() []jose.SignatureAlgorithm {
	return []jose.SignatureAlgorithm{jose.SignatureAlgorithm(s.key.Algorithm)}
}
func (s logoutSigner) SignPayload(input []byte, alg jose.SignatureAlgorithm) ([]byte, error) {
	if string(alg) != s.key.Algorithm {
		return nil, ax.ErrInvalid
	}
	return s.key.Sign(s.ctx, input)
}
