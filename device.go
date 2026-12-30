package authxly

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

// GrantTypeDeviceCode is the RFC 8628 OAuth 2.0 Device Authorization Grant type.
const GrantTypeDeviceCode = "urn:ietf:params:oauth:grant-type:device_code"

const (
	defaultDeviceTTL          = 10 * time.Minute
	defaultDeviceInterval     = 5 * time.Second
	defaultDeviceSlowDownStep = 5 * time.Second
	defaultDeviceAccessTTL    = 599 * time.Second
	userCodeAlphabet          = "BCDFGHJKLMNPQRSTVWXZ"
	userCodeRawLen            = 8
)

// DeviceConfig enables the RFC 8628 Device Authorization Grant when non-nil on
// Dependencies. When nil, device endpoints and grant type are disabled and
// omitted from discovery metadata.
type DeviceConfig struct {
	// VerificationURI is the fixed HTTPS URL of the host's device verification
	// page where the user enters the user_code.
	VerificationURI string
	// TTL is the lifetime of a pending device authorization request (default 10m).
	TTL time.Duration
	// Interval is the minimum polling interval enforced on the token endpoint (default 5s).
	Interval time.Duration
	// AccessTTL is the lifetime of access tokens issued via device flow (default 599s).
	AccessTTL time.Duration
}

// Lifetime returns the effective device authorization lifetime.
func (c *DeviceConfig) Lifetime() time.Duration {
	if c != nil && c.TTL > 0 {
		return c.TTL
	}
	return defaultDeviceTTL
}

// PollInterval returns the effective minimum polling interval.
func (c *DeviceConfig) PollInterval() time.Duration {
	if c != nil && c.Interval > 0 {
		return c.Interval
	}
	return defaultDeviceInterval
}

// TokenTTL returns the effective access token lifetime for device grants.
func (c *DeviceConfig) TokenTTL() time.Duration {
	if c != nil && c.AccessTTL > 0 {
		return c.AccessTTL
	}
	return defaultDeviceAccessTTL
}

// DeviceStatus represents the RFC 8628 polling state of a device request.
type DeviceStatus string

const (
	DevicePending      DeviceStatus = "authorization_pending"
	DeviceSlowDown     DeviceStatus = "slow_down"
	DeviceAccessDenied DeviceStatus = "access_denied"
	DeviceExpired      DeviceStatus = "expired_token"
	DeviceApproved     DeviceStatus = "approved"
)

// DeviceState is the read-only metadata returned to the host verification UI
// when looking up a user_code. It intentionally omits the device_code.
type DeviceState struct {
	ClientID  string
	Audience  string
	Scopes    []string
	ExpiresAt time.Time
	Status    DeviceStatus
}

// DevicePollResult is the outcome of one atomic Ledger.PollDevice call.
type DevicePollResult struct {
	Status     DeviceStatus
	GrantRef   string
	SessionRef string
	Subject    string
	Payload    []byte
	Interval   time.Duration
}

type deviceRecord struct {
	ClientID   string
	Audience   string
	Scopes     []string
	UserCode   string
	Status     DeviceStatus
	Binding    binding
	Subject    string
	SessionRef string
	Payload    []byte
	Interval   time.Duration
	LastPoll   time.Time
	Expires    time.Time
}

type deviceUserIndex struct {
	DeviceHash string
	Expires    time.Time
}

// GenerateUserCode generates an RFC 8628 §6.1 unambiguous 8-character uppercase
// consonant user code formatted as "XXXX-XXXX" (over 25 billion combinations).
func GenerateUserCode() (string, error) {
	var raw [userCodeRawLen]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	var out [userCodeRawLen + 1]byte
	for i := 0; i < userCodeRawLen; i++ {
		ch := userCodeAlphabet[int(raw[i])%len(userCodeAlphabet)]
		if i < 4 {
			out[i] = ch
		} else {
			out[i+1] = ch
		}
	}
	out[4] = '-'
	return string(out[:]), nil
}

// NormalizeUserCode canonicalizes user-entered device codes by uppercasing and
// stripping spaces and hyphens. Returns "" if the result is not a valid 8-char
// code from the unambiguous alphabet.
func NormalizeUserCode(raw string) string {
	var b strings.Builder
	b.Grow(userCodeRawLen)
	for _, r := range raw {
		if r == '-' || r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			continue
		}
		if r >= 'a' && r <= 'z' {
			r -= 'a' - 'A'
		}
		if !strings.ContainsRune(userCodeAlphabet, r) {
			return ""
		}
		b.WriteRune(r)
		if b.Len() > userCodeRawLen {
			return ""
		}
	}
	if b.Len() != userCodeRawLen {
		return ""
	}
	return b.String()
}

// BeginDevice atomically persists a pending RFC 8628 device authorization
// request indexed by both deviceHash and normalized userCode.
func (l Ledger) BeginDevice(c context.Context, deviceHash, userCode, clientID, audience string, scopes []string, ttl, interval time.Duration) error {
	norm := NormalizeUserCode(userCode)
	if deviceHash == "" || norm == "" || clientID == "" || audience == "" || len(scopes) == 0 || ttl <= 0 || interval <= 0 {
		return ErrDenied
	}
	seen := make(map[string]bool, len(scopes))
	cloned := make([]string, 0, len(scopes))
	for _, sc := range scopes {
		if !validScope(sc) || seen[sc] {
			return ErrDenied
		}
		seen[sc] = true
		cloned = append(cloned, sc)
	}
	return Update(c, l.Store, func(t Tx) error {
		now := l.now()
		var v ClientView
		found, e := load(c, t.Get, "client/"+clientID, &v)
		if e != nil {
			return e
		}
		if found {
			if !v.Enabled || !slices.Contains(v.Audiences, audience) {
				return ErrDenied
			}
			for _, sc := range cloned {
				if !slices.Contains(v.Scopes, sc) {
					return ErrDenied
				}
			}
		}
		exp := now.Add(ttl)
		rec := deviceRecord{
			ClientID: clientID,
			Binding:  binding{ClientRevision: v.Revision},
			Audience: audience,
			Scopes:   cloned,
			UserCode: norm,
			Status:   DevicePending,
			Interval: interval,
			Expires:  exp,
		}
		if e = create(c, t, "dc/"+deviceHash, rec); e != nil {
			return e
		}
		if e = create(c, t, "du/"+norm, deviceUserIndex{DeviceHash: deviceHash, Expires: exp}); e != nil {
			return e
		}
		if e = enqueue(c, t, "dc", deviceHash, exp); e != nil {
			return e
		}
		if e = enqueue(c, t, "du", norm, exp); e != nil {
			return e
		}
		return l.emit(c, t, EventDeviceStarted, deviceHash, now)
	})
}

// LookupDeviceByUserCode performs a read-only lookup of a pending device
// authorization request for the host verification UI.
func (l Ledger) LookupDeviceByUserCode(c context.Context, userCode string) (DeviceState, bool, error) {
	norm := NormalizeUserCode(userCode)
	if norm == "" {
		return DeviceState{}, false, nil
	}
	var out DeviceState
	var found bool
	err := view(c, l.Store, func(get func(context.Context, string) ([]byte, error)) error {
		now := l.now()
		var idx deviceUserIndex
		ok, e := load(c, get, "du/"+norm, &idx)
		if e != nil || !ok || !now.Before(idx.Expires) {
			return e
		}
		var rec deviceRecord
		ok, e = load(c, get, "dc/"+idx.DeviceHash, &rec)
		if e != nil || !ok || rec.Status != DevicePending || !now.Before(rec.Expires) {
			return e
		}
		out = DeviceState{
			ClientID:  rec.ClientID,
			Audience:  rec.Audience,
			Scopes:    slices.Clone(rec.Scopes),
			ExpiresAt: rec.Expires,
			Status:    rec.Status,
		}
		found = true
		return nil
	})
	if err != nil {
		return DeviceState{}, false, err
	}
	return out, found, nil
}

// ApproveDevice atomically approves a pending device authorization request on
// behalf of an authenticated host user and consumes the user_code.
func (l Ledger) ApproveDevice(c context.Context, userCode, subject, sessionRef string, payload []byte) (bool, error) {
	norm := NormalizeUserCode(userCode)
	if norm == "" || subject == "" || sessionRef == "" || len(payload) == 0 {
		return false, ErrDenied
	}
	approved := false
	err := Update(c, l.Store, func(t Tx) error {
		now := l.now()
		var idx deviceUserIndex
		ok, e := load(c, t.Get, "du/"+norm, &idx)
		if e != nil || !ok || !now.Before(idx.Expires) {
			return e
		}
		var rec deviceRecord
		ok, e = load(c, t.Get, "dc/"+idx.DeviceHash, &rec)
		if e != nil || !ok || rec.Status != DevicePending || !now.Before(rec.Expires) {
			return e
		}
		var sub subjectState
		if _, e = load(c, t.Get, "subject/"+subject, &sub); e != nil {
			return e
		}
		if sub.Disabled {
			return ErrDenied
		}
		if b, e := blocked(c, t.Get, sessionRef); e != nil || b {
			if e != nil {
				return e
			}
			return ErrDenied
		}
		var v ClientView
		foundView, e := load(c, t.Get, "client/"+rec.ClientID, &v)
		if e != nil {
			return e
		}
		if (foundView && !v.Enabled) || v.Revision != rec.Binding.ClientRevision {
			return ErrDenied
		}
		rec.Status = DeviceApproved
		rec.Subject = subject
		rec.SessionRef = sessionRef
		rec.Payload = slices.Clone(payload)
		rec.Binding = binding{
			Subject:         subject,
			Client:          rec.ClientID,
			SubjectRevision: sub.Revision,
			ClientRevision:  v.Revision,
		}
		if e = put(c, t, "dc/"+idx.DeviceHash, rec); e != nil {
			return e
		}
		if e = t.Delete(c, "du/"+norm); e != nil {
			return e
		}
		if e = recordSessionParticipant(c, t, sessionRef, subject, rec.ClientID); e != nil {
			return e
		}
		if e = l.emit(c, t, EventDeviceApproved, idx.DeviceHash, now); e != nil {
			return e
		}
		approved = true
		return nil
	})
	return approved && err == nil, err
}

// DenyDevice atomically denies a pending device authorization request and
// consumes the user_code.
func (l Ledger) DenyDevice(c context.Context, userCode string) (bool, error) {
	norm := NormalizeUserCode(userCode)
	if norm == "" {
		return false, ErrDenied
	}
	denied := false
	err := Update(c, l.Store, func(t Tx) error {
		now := l.now()
		var idx deviceUserIndex
		ok, e := load(c, t.Get, "du/"+norm, &idx)
		if e != nil || !ok || !now.Before(idx.Expires) {
			return e
		}
		var rec deviceRecord
		ok, e = load(c, t.Get, "dc/"+idx.DeviceHash, &rec)
		if e != nil || !ok || rec.Status != DevicePending || !now.Before(rec.Expires) {
			return e
		}
		rec.Status = DeviceAccessDenied
		if e = put(c, t, "dc/"+idx.DeviceHash, rec); e != nil {
			return e
		}
		if e = t.Delete(c, "du/"+norm); e != nil {
			return e
		}
		if e = l.emit(c, t, EventDeviceDenied, idx.DeviceHash, now); e != nil {
			return e
		}
		denied = true
		return nil
	})
	return denied && err == nil, err
}

// PollDevice atomically polls an RFC 8628 device authorization request from the
// token endpoint. It enforces client ownership, A26 exact expiration, RFC 8628
// §3.5 slow_down rate limiting, and single-use redemption into a standard grant
// and access token binding (compatible with InspectToken/RevokeToken/RevokeSession).
func (l Ledger) PollDevice(c context.Context, deviceHash, clientID, accessHash string, accessTTL time.Duration) (DevicePollResult, error) {
	return l.pollDevice(c, deviceHash, clientID, accessHash, accessTTL, nil)
}

// PollDeviceChecked checks a live device code owned by clientID before polling.
// The callback runs outside the transaction. Only DeviceApproved has a session,
// subject and payload. A failed check never consumes the approval.
func (l Ledger) PollDeviceChecked(c context.Context, deviceHash, clientID, accessHash string, accessTTL time.Duration, check func(status DeviceStatus, sessionRef string, access Access, payload []byte) error) (DevicePollResult, error) {
	if check == nil {
		return DevicePollResult{}, ErrDenied
	}
	return l.pollDevice(c, deviceHash, clientID, accessHash, accessTTL, check)
}

func readDevice(c context.Context, get func(context.Context, string) ([]byte, error), key, clientID string) (deviceRecord, []byte, error) {
	data, err := get(c, key)
	if errors.Is(err, ErrNotFound) {
		return deviceRecord{}, nil, nil
	}
	if err != nil {
		return deviceRecord{}, nil, err
	}
	var rec deviceRecord
	if err = json.Unmarshal(data, &rec); err != nil || rec.ClientID != clientID {
		return deviceRecord{}, nil, err
	}
	return rec, data, nil
}

func (l Ledger) pollDevice(c context.Context, deviceHash, clientID, accessHash string, accessTTL time.Duration, check func(DeviceStatus, string, Access, []byte) error) (DevicePollResult, error) {
	if deviceHash == "" || clientID == "" || accessHash == "" || accessTTL <= 0 {
		return DevicePollResult{}, ErrDenied
	}
	key := "dc/" + deviceHash
	var checked []byte
	if check != nil {
		rec, data, err := readDevice(c, l.Store.Get, key, clientID)
		if err != nil {
			return DevicePollResult{}, err
		}
		if data == nil || !l.now().Before(rec.Expires) {
			return DevicePollResult{Status: DeviceExpired}, nil
		}
		access := Access{Subject: rec.Subject, ClientID: clientID, Audience: rec.Audience, Scopes: rec.Scopes}
		if err := check(rec.Status, rec.SessionRef, access, rec.Payload); err != nil {
			return DevicePollResult{}, err
		}
		checked = data
	}
	var out DevicePollResult
	err := Update(c, l.Store, func(t Tx) error {
		now := l.now()
		rec, data, e := readDevice(c, t.Get, key, clientID)
		if e != nil {
			return e
		}
		if data == nil {
			out.Status = DeviceExpired
			return nil
		}
		if !now.Before(rec.Expires) {
			if e = t.Delete(c, key); e != nil {
				return e
			}
			if rec.Status == DevicePending && rec.UserCode != "" {
				if e = t.Delete(c, "du/"+rec.UserCode); e != nil {
					return e
				}
			}
			out = DevicePollResult{Status: DeviceExpired}
			return nil
		}
		switch rec.Status {
		case DeviceAccessDenied:
			if e = t.Delete(c, key); e != nil {
				return e
			}
			out = DevicePollResult{Status: DeviceAccessDenied}
			return nil
		case DevicePending:
			if !rec.LastPoll.IsZero() && now.Before(rec.LastPoll.Add(rec.Interval)) {
				rec.Interval += defaultDeviceSlowDownStep
				rec.LastPoll = now
				if e = put(c, t, key, rec); e != nil {
					return e
				}
				out = DevicePollResult{Status: DeviceSlowDown, Interval: rec.Interval}
				return nil
			}
			rec.LastPoll = now
			if e = put(c, t, key, rec); e != nil {
				return e
			}
			out = DevicePollResult{Status: DevicePending, Interval: rec.Interval}
			return nil
		case DeviceApproved:
			if checked != nil && !bytes.Equal(data, checked) {
				// Approval changed during this poll. Validate it on the next one.
				out.Status = DevicePending
				return nil
			}
			if e = t.Delete(c, key); e != nil {
				return e
			}
			valid, e := rec.Binding.current(c, t.Get)
			if e != nil {
				return e
			}
			if !valid {
				out = DevicePollResult{Status: DeviceAccessDenied}
				return nil
			}
			b, e := blocked(c, t.Get, rec.SessionRef)
			if e != nil {
				return e
			}
			if b {
				out = DevicePollResult{Status: DeviceAccessDenied}
				return nil
			}
			tokExp := now.Add(accessTTL)
			if e = create(c, t, "g/"+deviceHash, grant{
				Binding: rec.Binding,
				Ref:     rec.SessionRef,
				Payload: slices.Clone(rec.Payload),
				Expires: tokExp,
				Used:    true,
			}); e != nil {
				return e
			}
			if e = enqueue(c, t, "g", deviceHash, tokExp.Add(time.Second)); e != nil {
				return e
			}
			if e = create(c, t, "t/"+accessHash, token{Code: deviceHash, Expires: tokExp}); e != nil {
				return e
			}
			if e = enqueue(c, t, "t", accessHash, tokExp.Add(time.Second)); e != nil {
				return e
			}
			if e = l.emit(c, t, EventCodeExchanged, accessHash, now); e != nil {
				return e
			}
			out = DevicePollResult{
				Status:     DeviceApproved,
				GrantRef:   deviceHash,
				SessionRef: rec.SessionRef,
				Subject:    rec.Subject,
				Payload:    slices.Clone(rec.Payload),
				Interval:   rec.Interval,
			}
			return nil
		default:
			out = DevicePollResult{Status: DeviceExpired}
			return nil
		}
	})
	if err != nil {
		return DevicePollResult{}, err
	}
	return out, nil
}
