package authxly

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// BackChannelLogoutEventURI is the required OpenID Connect Back-Channel Logout 1.0
// events claim key.
const BackChannelLogoutEventURI = "http://schemas.openid.net/event/backchannel-logout"

// LogoutJob describes one pending RP back-channel logout notification.
// EventID is stable across retries so the RP can deduplicate by jti.
type LogoutJob struct {
	EventID    string
	ClientID   string
	SessionRef string
	Subject    string
	SID        string
}

// ErrNoLogoutTarget marks an intentionally skipped notification, not a failed delivery.
var ErrNoLogoutTarget = errors.New("authxly: no logout target")

// NotifyLogout delivers one back-channel logout notification to an RP.
type NotifyLogout func(context.Context, LogoutJob) error

// LogoutDeliveryReport summarizes one DeliverLogoutJobs pass.
type LogoutDeliveryReport struct {
	Delivered int
	Skipped   int
	Failed    int
}

// BackChannelLogoutClaims represents the standard JWT claim set of an OIDC
// Back-Channel Logout 1.0 logout_token.
type BackChannelLogoutClaims struct {
	Issuer   string         `json:"iss"`
	Subject  string         `json:"sub,omitempty"`
	Audience any            `json:"aud"`
	IssuedAt int64          `json:"iat"`
	Expires  int64          `json:"exp,omitempty"`
	JTI      string         `json:"jti"`
	SID      string         `json:"sid,omitempty"`
	Nonce    string         `json:"nonce,omitempty"`
	Events   map[string]any `json:"events"`
}

type sessionParticipants struct {
	Subject string
	Clients []string
}

// SessionID derives a deterministic pairwise opaque sid bound to (issuer, clientID, sessionRef).
// It never exposes the host's raw SessionRef to relying parties.
func SessionID(issuer, clientID, sessionRef string) string {
	if clientID == "" || sessionRef == "" {
		return ""
	}
	raw, _ := json.Marshal([]string{issuer, clientID, sessionRef})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func recordSessionParticipant(c context.Context, t Tx, ref, subject, clientID string) error {
	if ref == "" || clientID == "" {
		return nil
	}
	var sp sessionParticipants
	if _, e := load(c, t.Get, "sp/"+ref, &sp); e != nil {
		return e
	}
	changed := false
	if subject != "" && sp.Subject == "" {
		sp.Subject = subject
		changed = true
	}
	if !slices.Contains(sp.Clients, clientID) {
		sp.Clients = append(sp.Clients, clientID)
		changed = true
	}
	if !changed {
		return nil
	}
	return put(c, t, "sp/"+ref, sp)
}

func (l Ledger) enqueueSessionLogoutJobs(c context.Context, t Tx, ref, subject string) error {
	if ref == "" {
		return nil
	}
	var sp sessionParticipants
	ok, e := load(c, t.Get, "sp/"+ref, &sp)
	if e != nil || !ok || len(sp.Clients) == 0 {
		return e
	}
	if subject == "" {
		subject = sp.Subject
	}
	var tail uint64
	if _, e := load(c, t.Get, "bcl/tail", &tail); e != nil {
		return e
	}
	for _, clientID := range sp.Clients {
		job := LogoutJob{
			EventID:    rand.Text(),
			ClientID:   clientID,
			SessionRef: ref,
			Subject:    subject,
			SID:        SessionID(l.Issuer, clientID, ref),
		}
		if e := put(c, t, "bcl/"+strconv.FormatUint(tail, 10), job); e != nil {
			return e
		}
		tail++
	}
	if e := put(c, t, "bcl/tail", tail); e != nil {
		return e
	}
	return t.Delete(c, "sp/"+ref)
}

// PendingLogoutJobs returns the number of queued back-channel logout jobs.
func (l Ledger) PendingLogoutJobs(c context.Context) (int, error) {
	var pending int
	e := view(c, l.Store, func(get func(context.Context, string) ([]byte, error)) error {
		var head, tail uint64
		if _, err := load(c, get, "bcl/head", &head); err != nil {
			return err
		}
		if _, err := load(c, get, "bcl/tail", &tail); err != nil {
			return err
		}
		if tail > head {
			pending = int(tail - head)
		}
		return nil
	})
	return pending, e
}

// DeliverLogoutJobs attempts to deliver up to limit queued back-channel logout jobs.
// Delivery runs outside any write transaction. When one RP fails, its exact job
// (preserving EventID for jti idempotency) is requeued at the tail so other RPs
// are not head-of-line blocked.
func (l Ledger) DeliverLogoutJobs(c context.Context, limit int, notify NotifyLogout) (LogoutDeliveryReport, error) {
	var report LogoutDeliveryReport
	if limit < 1 || limit > 1000 {
		return report, errors.New("authxly: deliver logout jobs limit must be 1..1000")
	}
	if notify == nil {
		return report, ErrDenied
	}
	var maxAttempts int
	err := view(c, l.Store, func(get func(context.Context, string) ([]byte, error)) error {
		var head, tail uint64
		if _, e := load(c, get, "bcl/head", &head); e != nil {
			return e
		}
		if _, e := load(c, get, "bcl/tail", &tail); e != nil {
			return e
		}
		if tail > head {
			n := int(tail - head)
			if n > limit {
				n = limit
			}
			maxAttempts = n
		}
		return nil
	})
	if err != nil || maxAttempts == 0 {
		return report, err
	}
	for i := 0; i < maxAttempts; i++ {
		var seq uint64
		var job LogoutJob
		var hasJob bool
		err := view(c, l.Store, func(get func(context.Context, string) ([]byte, error)) error {
			if _, e := load(c, get, "bcl/head", &seq); e != nil {
				return e
			}
			ok, e := load(c, get, "bcl/"+strconv.FormatUint(seq, 10), &job)
			if e != nil || !ok {
				return e
			}
			hasJob = true
			return nil
		})
		if err != nil {
			return report, err
		}
		if !hasJob {
			break
		}
		notifyErr := notify(c, job)
		skipped := errors.Is(notifyErr, ErrNoLogoutTarget)
		var processed bool
		err = Update(c, l.Store, func(t Tx) error {
			var cur uint64
			if _, e := load(c, t.Get, "bcl/head", &cur); e != nil {
				return e
			}
			if cur != seq {
				return nil
			}
			if e := t.Delete(c, "bcl/"+strconv.FormatUint(seq, 10)); e != nil {
				return e
			}
			if e := put(c, t, "bcl/head", seq+1); e != nil {
				return e
			}
			now := l.now()
			if skipped {
				processed = true
				return nil
			}
			if notifyErr == nil {
				processed = true
				return l.emit(c, t, EventBackChannelLogoutSent, job.EventID, now)
			}
			var tail uint64
			if _, e := load(c, t.Get, "bcl/tail", &tail); e != nil {
				return e
			}
			if e := put(c, t, "bcl/"+strconv.FormatUint(tail, 10), job); e != nil {
				return e
			}
			if e := put(c, t, "bcl/tail", tail+1); e != nil {
				return e
			}
			processed = true
			return l.emit(c, t, EventBackChannelLogoutFailed, job.EventID, now)
		})
		if err != nil {
			return report, err
		}
		if processed {
			if skipped {
				report.Skipped++
			} else if notifyErr == nil {
				report.Delivered++
			} else {
				report.Failed++
			}
		}
	}
	return report, nil
}

// ValidateLogoutTokenClaims verifies an OIDC Back-Channel Logout 1.0 logout_token
// claim set against issuer, clientID, current time, and allowed clockSkew.
func ValidateLogoutTokenClaims(claims BackChannelLogoutClaims, issuer, clientID string, now time.Time, clockSkew time.Duration) error {
	if issuer == "" || clientID == "" {
		return ErrDenied
	}
	if clockSkew < 0 {
		clockSkew = 0
	}
	if claims.Issuer != issuer {
		return errors.New("authxly: logout token issuer mismatch")
	}
	if !audienceMatches(claims.Audience, clientID) {
		return errors.New("authxly: logout token audience mismatch")
	}
	if claims.JTI == "" {
		return errors.New("authxly: logout token missing jti")
	}
	if claims.Subject == "" && claims.SID == "" {
		return errors.New("authxly: logout token must contain sub or sid")
	}
	if claims.Nonce != "" {
		return errors.New("authxly: logout token must not contain nonce")
	}
	if claims.Events == nil {
		return errors.New("authxly: logout token missing events")
	}
	ev, ok := claims.Events[BackChannelLogoutEventURI]
	if !ok {
		return errors.New("authxly: logout token missing backchannel-logout event")
	}
	if _, isObj := ev.(map[string]any); !isObj {
		return errors.New("authxly: logout token event value must be JSON object")
	}
	if claims.IssuedAt <= 0 {
		return errors.New("authxly: logout token missing iat")
	}
	if time.Unix(claims.IssuedAt, 0).After(now.Add(clockSkew)) {
		return errors.New("authxly: logout token iat in the future")
	}
	if claims.Expires > 0 && now.After(time.Unix(claims.Expires, 0).Add(clockSkew)) {
		return errors.New("authxly: logout token expired")
	}
	return nil
}

func audienceMatches(aud any, clientID string) bool {
	switch v := aud.(type) {
	case string:
		return v == clientID
	case []string:
		return slices.Contains(v, clientID)
	case []any:
		for _, elem := range v {
			if s, ok := elem.(string); ok && s == clientID {
				return true
			}
		}
		return false
	default:
		return false
	}
}

// DeliverBackChannelHTTP posts a signed logout_token to an RP's HTTPS
// backchannel_logout_uri per OIDC Back-Channel Logout 1.0 §2.5.
func DeliverBackChannelHTTP(c context.Context, client *http.Client, targetURI, logoutToken string) error {
	if targetURI == "" || logoutToken == "" || !ValidRedirectURI(targetURI, false) {
		return ErrDenied
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	form := url.Values{"logout_token": {logoutToken}}.Encode()
	req, err := http.NewRequestWithContext(c, http.MethodPost, targetURI, strings.NewReader(form))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cache-Control", "no-store")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	return fmt.Errorf("authxly: back-channel logout rejected with status %d", resp.StatusCode)
}
