package ledger

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/apus-run/authxly/model"
	"github.com/apus-run/authxly/store"
)

// DeviceRequest pins a lookup across policy evaluation. Return only DeviceState to the UI.
type DeviceRequest struct {
	model.DeviceState
	code, hash     string
	ClientRevision string
	binding        model.Grant
}

// DevicePollResult is the outcome of one atomic Ledger.PollDevice call.
type DevicePollResult struct {
	Status   model.DeviceStatus
	Grant    model.Grant
	Interval time.Duration
}

type deviceRecord struct {
	UserCode          string
	Status            model.DeviceStatus
	Binding           model.Grant
	Interval          time.Duration
	LastPoll, Expires time.Time
}

type deviceUserIndex struct {
	DeviceHash string
	Expires    time.Time
}

// BeginDevice atomically persists a pending RFC 8628 device authorization
// request indexed by both deviceHash and normalized userCode.
func (l Ledger) BeginDevice(c context.Context, deviceHash, userCode string, client model.Client, audience string, scopes []string, ttl, interval time.Duration) error {
	norm := model.NormalizeUserCode(userCode)
	if deviceHash == "" || norm == "" || audience == "" || len(scopes) == 0 || ttl <= 0 || interval <= 0 {
		return model.ErrDenied
	}
	return l.updateClient(c, client, model.GrantTypeDeviceCode, func(t store.Tx, v model.Client) error {
		if !slices.Contains(v.Audiences, audience) || !model.ScopeSubset(scopes, v.Scopes) {
			return model.ErrDenied
		}
		now := l.now()
		var e error
		exp := now.Add(ttl)
		rec := deviceRecord{
			Binding: model.Grant{
				External:       l.external(),
				ClientRevision: v.Revision,
				SecurityEpoch:  v.EffectiveEpoch(),
				Issuer:         l.Issuer,
				ClientID:       v.ID,
				Audience:       audience,
				Scopes:         scopes,
				GrantType:      model.GrantTypeDeviceCode,
			},
			UserCode: norm,
			Status:   model.DevicePending,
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
		return l.emit(c, t, model.EventDeviceStarted, deviceHash, now)
	})
}

// LookupDeviceByUserCode performs a read-only lookup of a pending device
// authorization request for the host verification UI.
func (l Ledger) LookupDeviceByUserCode(c context.Context, userCode string) (DeviceRequest, bool, error) {
	norm := model.NormalizeUserCode(userCode)
	if norm == "" {
		return DeviceRequest{}, false, nil
	}

	var out DeviceRequest
	var found bool
	err := l.Store.View(c, func(r store.Reader) error {
		now := l.now()
		var idx deviceUserIndex
		ok, e := load(c, r, "du/"+norm, &idx)
		if e != nil || !ok || !now.Before(idx.Expires) {
			return e
		}
		var rec deviceRecord
		ok, e = load(c, r, "dc/"+idx.DeviceHash, &rec)
		if e != nil || !ok || rec.Status != model.DevicePending || !now.Before(rec.Expires) {
			return e
		}
		if ok, err := l.registered(c, r, rec.Binding); !ok {
			return err
		}

		out = DeviceRequest{
			code:           norm,
			hash:           idx.DeviceHash,
			binding:        rec.Binding,
			ClientRevision: rec.Binding.ClientRevision,
			DeviceState: model.DeviceState{
				RequestID: model.DeviceRequestID(fingerprint("device-request/" + idx.DeviceHash)),
				ClientID:  rec.Binding.ClientID,
				Audience:  rec.Binding.Audience,
				Scopes:    slices.Clone(rec.Binding.Scopes),
				ExpiresAt: rec.Expires,
				Status:    rec.Status,
			},
		}
		found = true
		return nil
	})
	if err != nil {
		return DeviceRequest{}, false, err
	}
	if found {
		if ok, err := l.externalGrantCurrent(c, out.binding); !ok {
			return DeviceRequest{}, false, err
		}
	}
	return out, found, nil
}

// DecideDevice consumes only the exact pending request seen before policy evaluation.
// A nil identity is an explicit denial. User codes may be reassigned after expiry.
func (l Ledger) DecideDevice(c context.Context, state DeviceRequest, who *model.Identity, scopes []string) error {
	if state.code == "" || state.hash == "" {
		return model.ErrDenied
	}
	// Policy callbacks may have changed the external registration.
	if ok, err := l.externalGrantCurrent(c, state.binding); err != nil {
		return err
	} else if !ok {
		return &model.Denial{Reason: model.ReasonClientChanged}
	}
	return l.Store.Update(c, func(t store.Tx) error {
		now := l.now()
		var idx deviceUserIndex
		ok, err := load(c, t, "du/"+state.code, &idx)
		if err != nil {
			return err
		}
		if !ok || !now.Before(idx.Expires) || idx.DeviceHash != state.hash {
			return model.ErrDenied
		}
		var rec deviceRecord
		ok, err = load(c, t, "dc/"+idx.DeviceHash, &rec)
		if err != nil {
			return err
		}
		if !ok || rec.Status != model.DevicePending || !now.Before(rec.Expires) || rec.UserCode != state.code || !rec.Expires.Equal(state.ExpiresAt) {
			return model.ErrDenied
		}
		if ok, err := l.registered(c, t, rec.Binding); err != nil {
			return err
		} else if !ok {
			return model.ErrDenied
		}
		kind := model.EventDeviceDenied
		rec.Status = model.DeviceAccessDenied
		if who != nil {
			if !who.SatisfiesAuth("", false, nil, now) || !model.ScopeSubset(scopes, rec.Binding.Scopes) {
				return model.ErrDenied
			}
			var sub subjectState
			if _, err := load(c, t, "subject/"+string(who.Subject), &sub); err != nil {
				return err
			}
			if sub.Disabled {
				return model.ErrDenied
			}
			if ended, err := blocked(c, t, string(who.SessionRef)); err != nil {
				return err
			} else if ended {
				return model.ErrDenied
			}
			rec.Status = model.DeviceApproved
			kind = model.EventDeviceApproved
			rec.Binding.Subject = who.Subject
			rec.Binding.SessionRef = who.SessionRef
			rec.Binding.SubjectRevision = sub.Revision
			rec.Binding.ID = model.GrantID(idx.DeviceHash)
			rec.Binding.Scopes = slices.Clone(scopes)
			if err := recordSessionParticipant(c, t, rec.Binding, rec.Expires); err != nil {
				return err
			}
		}
		if err := put(c, t, "dc/"+idx.DeviceHash, rec); err != nil {
			return err
		}
		if err := t.StateTx().Delete(c, "du/"+state.code); err != nil {
			return err
		}
		return l.emit(c, t, kind, idx.DeviceHash, now)
	})
}

// PollDevice atomically polls an RFC 8628 device authorization request from the
// token endpoint. It enforces client ownership, A26 exact expiration, RFC 8628
// §3.5 slow_down rate limiting, and single-use redemption into a standard grant
// and access token binding (compatible with InspectAccessToken/RevokeToken/RevokeSession).
func (l Ledger) PollDevice(c context.Context, deviceHash, clientID, accessHash string, accessTTL time.Duration) (DevicePollResult, error) {
	return l.pollDevice(c, deviceHash, clientID, accessHash, accessTTL, nil)
}

// PollDeviceChecked checks a live device code owned by clientID before polling.
// Only approved requests have a session and subject. A failed check outside
// the transaction does not consume the approval.
func (l Ledger) PollDeviceChecked(c context.Context, deviceHash, clientID, accessHash string, accessTTL time.Duration, check func(model.DeviceStatus, model.Grant) error) (DevicePollResult, error) {
	if check == nil {
		return DevicePollResult{}, model.ErrDenied
	}
	return l.pollDevice(c, deviceHash, clientID, accessHash, accessTTL, check)
}

func readDevice(c context.Context, r store.Reader, key, clientID string) (deviceRecord, []byte, error) {
	data, err := r.State().Get(c, key)
	if errors.Is(err, model.ErrNotFound) {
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

func (l Ledger) pollDevice(c context.Context, deviceHash, clientID, accessHash string, accessTTL time.Duration, check func(model.DeviceStatus, model.Grant) error) (DevicePollResult, error) {
	if deviceHash == "" || clientID == "" || accessHash == "" || accessTTL <= 0 {
		return DevicePollResult{}, model.ErrDenied
	}
	key := "dc/" + deviceHash
	var checked []byte
	if check != nil || l.external() {
		var rec deviceRecord
		var data []byte
		var valid bool
		err := l.Store.View(c, func(r store.Reader) error {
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
			return DevicePollResult{Status: model.DeviceExpired}, nil
		}
		if !valid {
			return DevicePollResult{Status: model.DeviceAccessDenied}, nil
		}
		if ok, err := l.externalGrantCurrent(c, rec.Binding); !ok {
			return DevicePollResult{Status: model.DeviceAccessDenied}, err
		}
		if check != nil {
			if err := check(rec.Status, rec.Binding); err != nil {
				return DevicePollResult{}, err
			}
			// A policy callback can change an external registration. Local clients
			// are rechecked by bindingCurrent in the issuance transaction below.
			if rec.Status == model.DeviceApproved && l.external() {
				if ok, err := l.externalGrantCurrent(c, rec.Binding); !ok {
					return DevicePollResult{Status: model.DeviceAccessDenied}, err
				}
			}
		}
		checked = data
	}
	var out DevicePollResult
	err := l.Store.Update(c, func(t store.Tx) error {
		now := l.now()
		out = DevicePollResult{}
		rec, data, e := readDevice(c, t, key, clientID)
		if e != nil {
			return e
		}
		if data == nil {
			out.Status = model.DeviceExpired
			return nil
		}
		if !now.Before(rec.Expires) {
			if e = t.StateTx().Delete(c, key); e != nil {
				return e
			}
			if rec.Status == model.DevicePending && rec.UserCode != "" {
				if e = t.StateTx().Delete(c, "du/"+rec.UserCode); e != nil {
					return e
				}
			}
			out = DevicePollResult{Status: model.DeviceExpired}
			return nil
		}
		switch rec.Status {
		case model.DeviceAccessDenied:
			if e = t.StateTx().Delete(c, key); e != nil {
				return e
			}
			out = DevicePollResult{Status: model.DeviceAccessDenied}
			return nil
		case model.DevicePending:
			if !rec.LastPoll.IsZero() && now.Before(rec.LastPoll.Add(rec.Interval)) {
				rec.Interval += 5 * time.Second
				rec.LastPoll = now
				if e = put(c, t, key, rec); e != nil {
					return e
				}
				out = DevicePollResult{Status: model.DeviceSlowDown, Interval: rec.Interval}
				return nil
			}
			rec.LastPoll = now
			if e = put(c, t, key, rec); e != nil {
				return e
			}
			out = DevicePollResult{Status: model.DevicePending, Interval: rec.Interval}
			return nil
		case model.DeviceApproved:
			if checked != nil && !bytes.Equal(data, checked) {
				// Approval changed during this poll. Validate it on the next one.
				out.Status = model.DevicePending
				return nil
			}
			if e = t.StateTx().Delete(c, key); e != nil {
				return e
			}
			valid, e := l.bindingCurrent(c, t, rec.Binding)
			if e != nil {
				return e
			}
			if !valid || rec.Binding.GrantType != model.GrantTypeDeviceCode || rec.Binding.ID != model.GrantID(deviceHash) || rec.Binding.SessionRef == "" {
				out = DevicePollResult{Status: model.DeviceAccessDenied}
				return nil
			}
			b, e := blocked(c, t, string(rec.Binding.SessionRef))
			if e != nil {
				return e
			}
			if b {
				out = DevicePollResult{Status: model.DeviceAccessDenied}
				return nil
			}
			if e = issueDirect(c, t, rec.Binding, model.Digest(accessHash), now, accessTTL); e != nil {
				return e
			}
			if e = l.emit(c, t, model.EventCodeExchanged, accessHash, now); e != nil {
				return e
			}
			out = DevicePollResult{Status: model.DeviceApproved, Grant: rec.Binding, Interval: rec.Interval}
			return nil
		default:
			out = DevicePollResult{Status: model.DeviceExpired}
			return nil
		}
	})
	if err != nil {
		return DevicePollResult{}, err
	}
	return out, nil
}
