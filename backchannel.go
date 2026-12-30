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
	Expires time.Time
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

// Only pre-v0.7 records lack a deadline. Rebuild it once from the
// session index, in the same snapshot as the new participant.
func participantDeadline(ctx context.Context, r Reader, ref string, until time.Time) (time.Time, error) {
	q := GrantQuery{SessionRef: SessionRef(ref), Limit: 500}
	for {
		page, err := r.Grants(ctx, q)
		if err != nil {
			return time.Time{}, err
		}
		for _, g := range page.Grants {
			if end := g.Deadline(); end.After(until) {
				until = end
			}
		}
		if page.Next == "" {
			return until, nil
		}
		q.Cursor = page.Next
	}
}

// Keep a session until the last associated approval or credential expires.
func recordSessionParticipant(c context.Context, t Tx, g Grant, until time.Time) error {
	ref, subject, clientID := string(g.SessionRef), string(g.Subject), string(g.ClientID)
	if ref == "" || clientID == "" {
		return nil
	}
	var sp sessionParticipants
	found, err := load(c, t, "sp/"+ref, &sp)
	if err != nil {
		return err
	}
	if found && sp.Expires.IsZero() {
		until, err = participantDeadline(c, t, ref, until)
		if err != nil {
			return err
		}
	}
	changed := false
	if until.After(sp.Expires) {
		sp.Expires = until
		if err := enqueue(c, t, "sp", ref, until); err != nil {
			return err
		}
		changed = true
	}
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
	ok, e := load(c, t, "sp/"+ref, &sp)
	if e != nil || !ok || len(sp.Clients) == 0 {
		return e
	}
	if subject == "" {
		subject = sp.Subject
	}
	var tail uint64
	if _, e := load(c, t, workNotifications+"tail", &tail); e != nil {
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
		if e := put(c, t, workNotifications+strconv.FormatUint(tail, 10), job); e != nil {
			return e
		}
		tail++
	}
	if e := put(c, t, workNotifications+"tail", tail); e != nil {
		return e
	}
	return t.StateTx().Delete(c, "sp/"+ref)
}

// PendingLogoutJobs returns the number of queued back-channel logout jobs.
func (l Ledger) PendingLogoutJobs(c context.Context) (int, error) {
	var pending int
	err := l.Store.View(c, func(r Reader) error {
		head, tail, err := bounds(c, r, workNotifications)
		if err == nil {
			pending = int(tail - head)
		}
		return err
	})
	if err != nil {
		return 0, err
	}
	return pending, nil
}

// DeliverLogoutJobs attempts a bounded batch outside the transaction.
// A failed job keeps its EventID and moves to the tail. Manual delivery
// reports failures in Failed. Worker also schedules the next attempt.
func (l Ledger) DeliverLogoutJobs(c context.Context, limit int, notify NotifyLogout) (LogoutDeliveryReport, error) {
	if notify == nil {
		return LogoutDeliveryReport{}, ErrDenied
	}
	return l.notifyBatch(c, limit, &batch{}, notify)
}

func (l Ledger) notifyBatch(ctx context.Context, limit int, b *batch, notify NotifyLogout) (LogoutDeliveryReport, error) {
	_, err := l.drainWork(ctx, workNotifications, limit, b, func(c context.Context, w workItem) error {
		return notify(c, *w.LogoutJob)
	})
	return LogoutDeliveryReport{Delivered: b.delivered, Skipped: b.skipped, Failed: b.retried}, err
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
