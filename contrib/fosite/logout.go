package fosite

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	ax "github.com/apus-run/authxly"
	jose "github.com/go-jose/go-jose/v4"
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

// NotifyLogout returns an authxly.NotifyLogout callback that signs an OIDC
// Back-Channel Logout 1.0 RS256 logout+jwt token and delivers it via HTTPS POST
// to the client's registered BackChannelLogoutURI. Clients without a configured
// BackChannelLogoutURI are skipped cleanly.
func (p *Provider) NotifyLogout(httpClient *http.Client) ax.NotifyLogout {
	return func(ctx context.Context, job ax.LogoutJob) error {
		if job.ClientID == "" || job.EventID == "" || (job.Subject == "" && job.SID == "") {
			return ax.ErrDenied
		}
		var targetURI string
		if cv, found, err := p.db.LookupClient(ctx, job.ClientID); err != nil {
			return err
		} else if found && cv.BackChannelLogoutURI != "" {
			targetURI = cv.BackChannelLogoutURI
		} else if cl, ok := p.cfg.client(job.ClientID); ok && cl.BackChannelLogoutURI != "" {
			targetURI = cl.BackChannelLogoutURI
		}
		if targetURI == "" {
			return nil
		}
		now := time.Now()
		if p.db.Now != nil {
			now = p.db.Now()
		}
		sid := job.SID
		if sid == "" && job.SessionRef != "" {
			sid = ax.SessionID(p.cfg.Issuer, job.ClientID, job.SessionRef)
		}
		claims := ax.BackChannelLogoutClaims{
			Issuer:   p.cfg.Issuer,
			Subject:  job.Subject,
			Audience: job.ClientID,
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
		alg := jose.RS256
		var signKey any = p.cfg.priv
		kid := p.cfg.kid
		if p.keySet != nil {
			sk, err := ax.ResolveSigningKey(ctx, p.keySet)
			if err != nil {
				return err
			}
			alg = jose.SignatureAlgorithm(sk.Algorithm)
			signKey = sk.Signer
			kid = sk.ID
		}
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
	}
}
