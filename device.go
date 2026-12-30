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
	Status   DeviceStatus
	Grant    Grant
	Interval time.Duration
}

type deviceRecord struct {
	UserCode          string
	Status            DeviceStatus
	Binding           binding
	Interval          time.Duration
	LastPoll, Expires time.Time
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
func (l Ledger) BeginDevice(c context.Context, deviceHash, userCode string, client Client, audience string, scopes []string, ttl, interval time.Duration) error {
	norm := NormalizeUserCode(userCode)
	if deviceHash == "" || norm == "" || audience == "" || len(scopes) == 0 || ttl <= 0 || interval <= 0 {
		return ErrDenied
	}
	return l.updateClient(c, client, GrantTypeDeviceCode, func(t Tx, v Client) error {
		if !slices.Contains(v.Audiences, audience) || !scopeSubset(scopes, v.Scopes) {
			return ErrDenied
		}
		now := l.now()
		var e error
		exp := now.Add(ttl)
		rec := deviceRecord{
			Binding:  binding{External: l.external(), Grant: Grant{ClientRevision: v.Revision, Issuer: l.Issuer, ClientID: ClientID(v.ID), Audience: audience, Scopes: scopes, GrantType: GrantTypeDeviceCode}},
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
	var bindingSnapshot Grant
	var out DeviceState
	var found bool
	err := l.Store.View(c, func(r Reader) error {
		now := l.now()
		var idx deviceUserIndex
		ok, e := load(c, r, "du/"+norm, &idx)
		if e != nil || !ok || !now.Before(idx.Expires) {
			return e
		}
		var rec deviceRecord
		ok, e = load(c, r, "dc/"+idx.DeviceHash, &rec)
		if e != nil || !ok || rec.Status != DevicePending || !now.Before(rec.Expires) {
			return e
		}
		if ok, err := l.registered(c, r, rec.Binding); !ok {
			return err
		}
		bindingSnapshot = rec.Binding.Grant
		out = DeviceState{
			ClientID:  string(rec.Binding.ClientID),
			Audience:  rec.Binding.Audience,
			Scopes:    slices.Clone(rec.Binding.Scopes),
			ExpiresAt: rec.Expires,
			Status:    rec.Status,
		}
		found = true
		return nil
	})
	if err != nil {
		return DeviceState{}, false, err
	}
	if found {
		if ok, err := l.externalGrantCurrent(c, bindingSnapshot); !ok {
			return DeviceState{}, false, err
		}
	}
	return out, found, nil
}

// ApproveDevice atomically approves a pending device authorization request on
// behalf of an authenticated host user and consumes the user_code.
func (l Ledger) ApproveDevice(c context.Context, userCode, subject, sessionRef string) (bool, error) {
	norm := NormalizeUserCode(userCode)
	if norm == "" || subject == "" || sessionRef == "" {
		return false, ErrDenied
	}
	if l.external() {
		if _, ok, err := l.LookupDeviceByUserCode(c, userCode); err != nil || !ok {
			return false, err
		}
	}
	approved := false
	err := l.Store.Update(c, func(t Tx) error {
		approved = false
		now := l.now()
		var idx deviceUserIndex
		ok, e := load(c, t, "du/"+norm, &idx)
		if e != nil || !ok || !now.Before(idx.Expires) {
			return e
		}
		var rec deviceRecord
		ok, e = load(c, t, "dc/"+idx.DeviceHash, &rec)
		if e != nil || !ok || rec.Status != DevicePending || !now.Before(rec.Expires) {
			return e
		}
		var sub subjectState
		if _, e = load(c, t, "subject/"+subject, &sub); e != nil {
			return e
		}
		if sub.Disabled {
			return ErrDenied
		}
		if b, e := blocked(c, t, sessionRef); e != nil || b {
			if e != nil {
				return e
			}
			return ErrDenied
		}
		if ok, err := l.registered(c, t, rec.Binding); err != nil {
			return err
		} else if !ok {
			return ErrDenied
		}
		rec.Status = DeviceApproved
		rec.Binding.Subject = SubjectID(subject)
		rec.Binding.SessionRef = SessionRef(sessionRef)
		rec.Binding.SubjectRevision = sub.Revision
		rec.Binding.ID = GrantID(idx.DeviceHash)
		if e = put(c, t, "dc/"+idx.DeviceHash, rec); e != nil {
			return e
		}
		if e = t.Delete(c, "du/"+norm); e != nil {
			return e
		}
		if e = recordSessionParticipant(c, t, sessionRef, subject, string(rec.Binding.ClientID)); e != nil {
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
	err := l.Store.Update(c, func(t Tx) error {
		denied = false
		now := l.now()
		var idx deviceUserIndex
		ok, e := load(c, t, "du/"+norm, &idx)
		if e != nil || !ok || !now.Before(idx.Expires) {
			return e
		}
		var rec deviceRecord
		ok, e = load(c, t, "dc/"+idx.DeviceHash, &rec)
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
// Only approved requests have a session and subject. A failed check outside
// the transaction does not consume the approval.
func (l Ledger) PollDeviceChecked(c context.Context, deviceHash, clientID, accessHash string, accessTTL time.Duration, check func(DeviceStatus, Grant) error) (DevicePollResult, error) {
	if check == nil {
		return DevicePollResult{}, ErrDenied
	}
	return l.pollDevice(c, deviceHash, clientID, accessHash, accessTTL, check)
}

func readDevice(c context.Context, r Reader, key, clientID string) (deviceRecord, []byte, error) {
	data, err := r.Get(c, key)
	if errors.Is(err, ErrNotFound) {
		return deviceRecord{}, nil, nil
	}
	if err != nil {
		return deviceRecord{}, nil, err
	}
	var rec deviceRecord
	if err = json.Unmarshal(data, &rec); err != nil || string(rec.Binding.ClientID) != clientID {
		return deviceRecord{}, nil, err
	}
	return rec, data, nil
}

func (l Ledger) pollDevice(c context.Context, deviceHash, clientID, accessHash string, accessTTL time.Duration, check func(DeviceStatus, Grant) error) (DevicePollResult, error) {
	if deviceHash == "" || clientID == "" || accessHash == "" || accessTTL <= 0 {
		return DevicePollResult{}, ErrDenied
	}
	key := "dc/" + deviceHash
	var checked []byte
	if check != nil || l.external() {
		var rec deviceRecord
		var data []byte
		var valid bool
		err := l.Store.View(c, func(r Reader) error {
			var err error
			rec, data, err = readDevice(c, r, key, clientID)
			if err != nil || data == nil {
				return err
			}
			valid, err = l.registered(c, r, rec.Binding)
			return err
		})
		if err != nil {
			return DevicePollResult{}, err
		}
		if data == nil || !l.now().Before(rec.Expires) {
			return DevicePollResult{Status: DeviceExpired}, nil
		}
		if !valid {
			return DevicePollResult{Status: DeviceAccessDenied}, nil
		}
		if ok, err := l.externalGrantCurrent(c, rec.Binding.Grant); !ok {
			return DevicePollResult{Status: DeviceAccessDenied}, err
		}
		if check != nil {
			if err := check(rec.Status, rec.Binding.Grant); err != nil {
				return DevicePollResult{}, err
			}
		}
		checked = data
	}
	var out DevicePollResult
	err := l.Store.Update(c, func(t Tx) error {
		now := l.now()
		out = DevicePollResult{}
		rec, data, e := readDevice(c, t, key, clientID)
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
			valid, e := l.bindingCurrent(c, t, rec.Binding)
			if e != nil {
				return e
			}
			if !valid || rec.Binding.GrantType != GrantTypeDeviceCode || rec.Binding.ID != GrantID(deviceHash) || rec.Binding.SessionRef == "" {
				out = DevicePollResult{Status: DeviceAccessDenied}
				return nil
			}
			b, e := blocked(c, t, string(rec.Binding.SessionRef))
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
				Ref:     string(rec.Binding.SessionRef),
				Expires: tokExp,
				Used:    true,
			}); e != nil {
				return e
			}
			if e = enqueue(c, t, "g", deviceHash, tokExp.Add(time.Second)); e != nil {
				return e
			}
			if e = create(c, t, "t/"+accessHash, token{Code: deviceHash, Scopes: rec.Binding.Scopes, Audience: rec.Binding.Audience, Expires: tokExp}); e != nil {
				return e
			}
			if e = enqueue(c, t, "t", accessHash, tokExp.Add(time.Second)); e != nil {
				return e
			}
			if e = l.emit(c, t, EventCodeExchanged, accessHash, now); e != nil {
				return e
			}
			out = DevicePollResult{Status: DeviceApproved, Grant: rec.Binding.Grant, Interval: rec.Interval}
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
