package authxly

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Ledger combines transactional CRUD into protocol transitions.
// Assign a dedicated Store namespace to each issuer.
type Ledger struct {
	Store  Store
	Issuer string
	Now    func() time.Time
}

func (l Ledger) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

type pending struct {
	Binding           binding
	Ref, Proof, Query string
	At                time.Time
}

type grant struct {
	Binding       binding
	Ref           string
	Payload       []byte
	Expires       time.Time
	Used, Revoked bool
}

type token struct {
	// Only present when a rotation grants less than the family.
	Payload []byte `json:",omitempty"`
	Code    string
	Family  string
	Expires time.Time
}

type due struct {
	Key string
	At  time.Time
}

type subjectState struct {
	Disabled bool
	Revision string
}

type binding struct {
	Subject, Client, SubjectRevision, ClientRevision string
	Standalone                                       bool
}

func (b binding) current(c context.Context, get func(context.Context, string) ([]byte, error)) (bool, error) {
	if b.Standalone {
		return true, nil
	}
	if b.Subject == "" || b.Client == "" {
		return false, nil
	}
	var s subjectState
	var v ClientView
	if _, e := load(c, get, "subject/"+b.Subject, &s); e != nil {
		return false, e
	}
	found, e := load(c, get, "client/"+b.Client, &v)
	if e != nil {
		return false, e
	}
	return !s.Disabled && s.Revision == b.SubjectRevision && (!found || v.Enabled) && v.Revision == b.ClientRevision, nil
}

func load(c context.Context, get func(context.Context, string) ([]byte, error), k string, out any) (bool, error) {
	v, e := get(c, k)
	if errors.Is(e, ErrNotFound) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	if e = json.Unmarshal(v, out); e != nil {
		return false, e
	}
	return true, nil
}

func put(c context.Context, t Tx, k string, v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	return t.Set(c, k, b)
}

func create(c context.Context, t Tx, k string, v any) error {
	_, e := t.Get(c, k)
	if e == nil {
		return ErrDuplicate
	}
	if !errors.Is(e, ErrNotFound) {
		return e
	}
	return put(c, t, k, v)
}

func enqueue(c context.Context, t Tx, kind, key string, at time.Time) error {
	prefix := "expiry/" + kind + "/"
	var n uint64
	if _, e := load(c, t.Get, prefix+"tail", &n); e != nil {
		return e
	}
	if e := put(c, t, prefix+strconv.FormatUint(n, 10), due{key, at}); e != nil {
		return e
	}
	return put(c, t, prefix+"tail", n+1)
}

func blocked(c context.Context, get func(context.Context, string) ([]byte, error), ref string) (bool, error) {
	_, e := get(c, "f/"+ref)
	if e == nil {
		return true, nil
	}
	if !errors.Is(e, ErrNotFound) {
		return true, e
	}
	return archived(c, get, "f", ref, nil)
}

func validGrantInput(id, ref string, a Access, redirect string) bool {
	return id != "" && ref != "" && redirect != "" && a.Subject != "" && a.ClientID != "" && a.Audience != "" && len(a.Scopes) > 0
}

// bindAccess checks live restrictions and captures both revisions in the
// same transaction as the consent or silent grant. Native registration
// checks remain the adapter's responsibility when there is no client view.
func bindAccess(c context.Context, t Tx, ref string, a Access, redirect string) (binding, bool, error) {
	var sub subjectState
	if _, err := load(c, t.Get, "subject/"+a.Subject, &sub); err != nil || sub.Disabled {
		return binding{}, false, err
	}
	var v ClientView
	found, err := load(c, t.Get, "client/"+a.ClientID, &v)
	if err != nil {
		return binding{}, false, err
	}
	if found {
		matches := func(reg string) bool { return MatchRedirectURI(reg, redirect, v.Public) }
		if !v.Enabled || !slices.Contains(v.Audiences, a.Audience) || !slices.ContainsFunc(v.RedirectURIs, matches) {
			return binding{}, false, nil
		}
		for _, scope := range a.Scopes {
			if !slices.Contains(v.Scopes, scope) {
				return binding{}, false, nil
			}
		}
	}
	if ended, err := blocked(c, t.Get, ref); err != nil || ended {
		return binding{}, false, err
	}
	return binding{Subject: a.Subject, Client: a.ClientID, SubjectRevision: sub.Revision, ClientRevision: v.Revision}, true, nil
}

func (l Ledger) Begin(c context.Context, id, ref, proof, q string, at time.Time) error {
	if id == "" || ref == "" {
		return ErrDenied
	}
	return Update(c, l.Store, func(t Tx) error {
		return l.startConsent(c, t, id, pending{binding{Standalone: true}, ref, proof, q, at})
	})
}

// BeginAccess rejects ended sessions and captures both revisions in the
// same transaction as the pending consent and EventInteractionStarted.
func (l Ledger) BeginAccess(c context.Context, id, ref, proof, q string, at time.Time, a Access, redirect string) error {
	if !validGrantInput(id, ref, a, redirect) {
		return ErrDenied
	}
	return Update(c, l.Store, func(t Tx) error {
		p := pending{Ref: ref, Proof: proof, Query: q, At: at}
		return l.beginAccess(c, t, id, p, a, redirect)
	})
}

func (l Ledger) beginAccess(c context.Context, t Tx, id string, p pending, a Access, redirect string) error {
	b, ok, err := bindAccess(c, t, p.Ref, a, redirect)
	if err != nil {
		return err
	}
	if !ok {
		return ErrDenied
	}
	p.Binding = b
	return l.startConsent(c, t, id, p)
}

func (l Ledger) startConsent(c context.Context, t Tx, id string, p pending) error {
	if err := create(c, t, "p/"+id, p); err != nil {
		return err
	}
	if err := enqueue(c, t, "p", id, p.At.Add(interactionTTL)); err != nil {
		return err
	}
	return l.emit(c, t, EventInteractionStarted, id, p.At)
}

func (p pending) current(c context.Context, get func(context.Context, string) ([]byte, error), ref string, now time.Time) (bool, error) {
	if p.Ref != ref || !now.Before(p.At.Add(interactionTTL)) {
		return false, nil
	}
	if valid, err := p.Binding.current(c, get); err != nil || !valid {
		return false, err
	}
	ended, err := blocked(c, get, p.Ref)
	return !ended && err == nil, err
}

func (l Ledger) Pending(c context.Context, id, ref, proof string) (string, time.Time, error) {
	var q string
	var at time.Time
	e := view(c, l.Store, func(get func(context.Context, string) ([]byte, error)) error {
		var p pending
		ok, e := load(c, get, "p/"+id, &p)
		if e != nil || !ok || p.Proof != proof {
			return e
		}
		if valid, e := p.current(c, get, ref, l.now()); e != nil || !valid {
			return e
		}
		q, at = p.Query, p.At
		return nil
	})
	if e != nil {
		return "", time.Time{}, e
	}
	return q, at, nil
}

func (l Ledger) Approve(c context.Context, k, ref string, body []byte, id string) (bool, error) {
	approved := false
	e := Update(c, l.Store, func(t Tx) error {
		now := l.now()
		var p pending
		ok, e := load(c, t.Get, "p/"+id, &p)
		if e != nil || !ok {
			return e
		}
		if valid, e := p.current(c, t.Get, ref, now); e != nil || !valid {
			return e
		}
		if e = t.Delete(c, "p/"+id); e != nil {
			return e
		}
		if err := l.createGrant(c, t, k, ref, body, p.Binding, now); err != nil {
			return err
		}
		approved = true
		return nil
	})
	return approved && e == nil, e
}

func (l Ledger) createGrant(c context.Context, t Tx, k, ref string, body []byte, b binding, now time.Time) error {
	if e := create(c, t, "g/"+k, grant{Binding: b, Ref: ref, Payload: body, Expires: now.Add(time.Minute)}); e != nil {
		return e
	}
	if e := enqueue(c, t, "g", k, now.Add(661*time.Second)); e != nil {
		return e
	}
	if !b.Standalone && b.Client != "" {
		if e := recordSessionParticipant(c, t, ref, b.Subject, b.Client); e != nil {
			return e
		}
	}
	if e := create(c, t, "e/"+k+"/approved", true); e != nil {
		return e
	}
	return l.emit(c, t, EventGrantApproved, k, now)
}

// Deny consumes a pending interaction once. Only use a validated registered redirect.
func (l Ledger) Deny(c context.Context, id, ref, proof, redirect, state string) (string, error) {
	if !ValidRedirectURI(redirect, true) {
		return "", ErrDenied
	}
	u, e := url.Parse(redirect)
	if e != nil {
		return "", ErrDenied
	}
	q := u.Query()
	q.Del("code")
	q.Set("error", "access_denied")
	q.Set("state", state)
	u.RawQuery = q.Encode()
	e = Update(c, l.Store, func(t Tx) error {
		var p pending
		ok, e := load(c, t.Get, "p/"+id, &p)
		if e != nil {
			return e
		}
		now := l.now()
		if !ok || p.Proof != proof {
			return ErrDenied
		}
		valid, err := p.current(c, t.Get, ref, now)
		if err != nil {
			return err
		}
		if !valid {
			return ErrDenied
		}
		if _, e = t.Get(c, "confirmed/"+id); e == nil {
			return ErrDenied
		} else if !errors.Is(e, ErrNotFound) {
			return e
		}
		if e = t.Delete(c, "p/"+id); e != nil {
			return e
		}
		return l.emit(c, t, EventGrantDenied, id, now)
	})
	if e != nil {
		return "", e
	}
	return u.String(), nil
}

func (l Ledger) Code(c context.Context, k string) (string, []byte, error) {
	var ref string
	var payload []byte
	e := view(c, l.Store, func(get func(context.Context, string) ([]byte, error)) error {
		var g grant
		ok, e := load(c, get, "g/"+k, &g)
		if !ok || g.Revoked || !l.now().Before(g.Expires) {
			return e
		}
		if valid, e := g.Binding.current(c, get); !valid {
			return e
		}
		ref, payload = g.Ref, g.Payload
		return nil
	})
	if e != nil {
		return "", nil, e
	}
	return ref, payload, nil
}

// Both exchange paths must apply the same reuse and revocation rules.
func (l Ledger) consumeCode(c context.Context, t Tx, key, ref string, now time.Time) (grant, bool, error) {
	var g grant
	ok, err := load(c, t.Get, "g/"+key, &g)
	if err != nil || !ok || g.Ref != ref || g.Revoked || !now.Before(g.Expires) {
		return grant{}, false, err
	}
	if valid, err := g.Binding.current(c, t.Get); err != nil || !valid {
		return grant{}, false, err
	}
	if b, err := blocked(c, t.Get, ref); err != nil || b {
		return grant{}, false, err
	}
	if g.Used {
		if err := revokeGrant(c, t, key, &g); err != nil {
			return grant{}, false, err
		}
		if err := create(c, t, "e/"+key+"/reuse", true); err != nil {
			return grant{}, false, err
		}
		return grant{}, false, l.emit(c, t, EventCodeReused, key, now)
	}
	g.Used = true
	err = put(c, t, "g/"+key, g)
	return g, err == nil, err
}

func (l Ledger) Publish(c context.Context, k, ref, hash string) (bool, error) {
	issued := false
	e := Update(c, l.Store, func(t Tx) error {
		now := l.now()
		_, ok, e := l.consumeCode(c, t, k, ref, now)
		if !ok {
			return e
		}
		if e = create(c, t, "t/"+hash, token{Code: k, Expires: now.Add(599 * time.Second)}); e != nil {
			return e
		}
		if e = enqueue(c, t, "t", hash, now.Add(600*time.Second)); e != nil {
			return e
		}
		if e = l.emit(c, t, EventCodeExchanged, hash, now); e != nil {
			return e
		}
		issued = true
		return create(c, t, "e/"+k+"/issued", true)
	})
	return issued && e == nil, e
}

func (l Ledger) Token(c context.Context, k string) (string, []byte, error) {
	ref, b, _, err := l.InspectToken(c, k)
	return ref, b, err
}

// InspectToken reads one live binding. The caller must recheck session and policy.
func (l Ledger) InspectToken(c context.Context, k string) (string, []byte, time.Time, error) {
	ref, payload, expiry, _, err := l.InspectAccessToken(c, k)
	return ref, payload, expiry, err
}

// InspectAccessToken reads one live access token binding and reports whether it
// belongs to an offline_access refresh family configured to survive central logout.
func (l Ledger) InspectAccessToken(c context.Context, k string) (string, []byte, time.Time, bool, error) {
	var ref string
	var payload []byte
	var expiry time.Time
	var offlineSurvives bool

	e := view(c, l.Store, func(get func(context.Context, string) ([]byte, error)) error {
		now := l.now()
		var a token
		ok, e := load(c, get, "t/"+k, &a)
		if e != nil || !ok || !now.Before(a.Expires) {
			return e
		}
		if a.Family != "" {
			var rf refreshFamily
			ok, e = load(c, get, "rf/"+a.Family, &rf)
			if e != nil || !ok || rf.Code != a.Code {
				return e
			}
			if valid, err := rf.active(c, get, now); !valid {
				return err
			}
			survives := rf.Offline && rf.OfflineSurvivesLogout
			ref = rf.Ref
			payload = a.payload(rf)
			expiry = a.Expires
			offlineSurvives = survives
			return nil
		}
		var candidate grant
		ok, e = load(c, get, "g/"+a.Code, &candidate)
		if e != nil || !ok || !candidate.Used || candidate.Revoked {
			return e
		}
		if valid, e := candidate.Binding.current(c, get); e != nil || !valid {
			return e
		}
		if b, e := blocked(c, get, candidate.Ref); e != nil || b {
			return e
		}
		ref = candidate.Ref
		payload = candidate.Payload
		expiry = a.Expires
		return nil
	})
	if e != nil {
		return "", nil, time.Time{}, false, e
	}
	return ref, payload, expiry, offlineSurvives, nil
}

// RevokeToken conditionally removes one token, preserving its parent grant.
// owns must be a pure in-memory check; do not call the store from inside it.
func (l Ledger) RevokeToken(c context.Context, k string, owns func([]byte) bool) error {
	if owns == nil {
		return ErrDenied
	}
	return Update(c, l.Store, func(t Tx) error {
		now := l.now()
		var a token
		ok, e := load(c, t.Get, "t/"+k, &a)
		if !ok || !now.Before(a.Expires) {
			return e
		}
		if a.Family != "" {
			var rf refreshFamily
			ok, e = load(c, t.Get, "rf/"+a.Family, &rf)
			if !ok || rf.Code != a.Code || rf.Revoked || !owns(a.payload(rf)) {
				return e
			}
		} else {
			var g grant
			ok, e = load(c, t.Get, "g/"+a.Code, &g)
			if !ok || !g.Used || g.Revoked || !owns(g.Payload) {
				return e
			}
		}
		if e = t.Delete(c, "t/"+k); e != nil {
			return e
		}
		if e = create(c, t, "e/"+k+"/revoked", true); e != nil {
			return e
		}
		return l.emit(c, t, EventTokenRevoked, k, now)
	})
}

// The grant can expire before its refresh family. The reverse link lives
// until family cleanup and is updated in the same transaction as issuance.
func revokeGrant(c context.Context, t Tx, ref string, g *grant) error {
	if g != nil {
		g.Revoked = true
		if err := put(c, t, "g/"+ref, g); err != nil {
			return err
		}
		if !g.Used {
			return nil
		}
	}
	var family string
	if ok, err := load(c, t.Get, "gf/"+ref, &family); err != nil || !ok {
		return err
	}
	var rf refreshFamily
	if ok, err := load(c, t.Get, "rf/"+family, &rf); err != nil || !ok || rf.Revoked {
		return err
	}
	if rf.Code != ref {
		return ErrDenied
	}
	rf.Revoked = true
	return put(c, t, "rf/"+family, rf)
}

func grantRevocation(c context.Context, get getter, ref string) (bool, error) {
	for _, suffix := range []string{"/grant-revoked", "/reuse"} {
		var revoked bool
		if _, err := load(c, get, "e/"+ref+suffix, &revoked); err != nil || revoked {
			return revoked, err
		}
	}
	return false, nil
}

func (l Ledger) RevokeGrant(c context.Context, ref string) error {
	if ref == "" {
		return ErrDenied
	}
	return Update(c, l.Store, func(t Tx) error {
		var g grant
		ok, e := load(c, t.Get, "g/"+ref, &g)
		if e != nil || g.Revoked {
			return e
		}
		if ok {
			e = revokeGrant(c, t, ref, &g)
		} else {
			// Older families have only issuance and revocation receipts.
			var issued bool
			if _, err := load(c, t.Get, "e/"+ref+"/issued", &issued); err != nil || !issued {
				return err
			}
			if revoked, err := grantRevocation(c, t.Get, ref); err != nil || revoked {
				return err
			}
			e = revokeGrant(c, t, ref, nil)
		}
		if e != nil {
			return e
		}
		if e = put(c, t, "e/"+ref+"/grant-revoked", true); e != nil {
			return e
		}
		return l.emit(c, t, EventGrantRevoked, ref, l.now())
	})
}

func (l Ledger) RevokeSession(c context.Context, ref string) error {
	if ref == "" {
		return ErrDenied
	}
	return Update(c, l.Store, func(t Tx) error {
		if b, e := blocked(c, t.Get, ref); b || e != nil {
			return e
		}
		if e := put(c, t, "f/"+ref, true); e != nil {
			return e
		}
		if e := put(c, t, "logout/"+ref, true); e != nil {
			return e
		}
		if e := pushWork(c, t, workLogouts, workItem{Ref: ref}); e != nil {
			return e
		}
		if e := l.enqueueSessionLogoutJobs(c, t, ref, ""); e != nil {
			return e
		}
		return l.emit(c, t, EventSessionEnded, ref, l.now())
	})
}

func (l Ledger) LookupClient(c context.Context, id string) (ClientView, bool, error) {
	if id == "" {
		return ClientView{}, false, nil
	}
	var v ClientView
	ok, e := load(c, l.Store.Get, "client/"+id, &v)
	return v, ok, e
}

// SaveClient creates with an empty revision or replaces the exact revision read.
// Each successful write invalidates outstanding grants for this client.
// A confidential client without browser or logout routes may omit RedirectURIs.
// Such a client cannot start an authorization code flow.
func (l Ledger) SaveClient(c context.Context, v ClientView) (ClientView, error) {
	if v.ID == "" || len(v.Scopes) == 0 || len(v.Audiences) == 0 {
		return ClientView{}, ErrDenied
	}
	if len(v.RedirectURIs) == 0 && (v.Public || len(v.LogoutRedirectURIs) != 0 || v.BackChannelLogoutURI != "") {
		return ClientView{}, ErrDenied
	}
	if v.BackChannelLogoutURI != "" && !ValidRedirectURI(v.BackChannelLogoutURI, false) {
		return ClientView{}, ErrDenied
	}
	for _, list := range [][]string{v.RedirectURIs, v.LogoutRedirectURIs} {
		for _, raw := range list {
			if !ValidRedirectURI(raw, v.Public) {
				return ClientView{}, ErrDenied
			}
		}
	}
	for _, x := range v.Scopes {
		if !validScope(x) {
			return ClientView{}, ErrDenied
		}
	}
	for _, x := range v.Audiences {
		if strings.TrimSpace(x) == "" {
			return ClientView{}, ErrDenied
		}
	}
	v.RedirectURIs = slices.Clone(v.RedirectURIs)
	v.LogoutRedirectURIs = slices.Clone(v.LogoutRedirectURIs)
	v.Scopes = slices.Clone(v.Scopes)
	v.Audiences = slices.Clone(v.Audiences)
	e := Update(c, l.Store, func(t Tx) error {
		var old ClientView
		found, e := load(c, t.Get, "client/"+v.ID, &old)
		if e != nil {
			return e
		}
		if found != (v.Revision != "") || old.Revision != v.Revision {
			return ErrConflict
		}
		v.Revision = rand.Text()
		if e := put(c, t, "client/"+v.ID, v); e != nil {
			return e
		}
		if !v.Enabled {
			return l.emit(c, t, EventClientDisabled, v.ID, l.now())
		}
		return nil
	})
	if e != nil {
		return ClientView{}, e
	}
	return v, nil
}

func (l Ledger) SetSubjectEnabled(c context.Context, sub string, enabled bool) error {
	return l.subject(c, sub, &enabled)
}

func (l Ledger) RevokeSubject(c context.Context, sub string) error { return l.subject(c, sub, nil) }

func (l Ledger) subject(c context.Context, sub string, enabled *bool) error {
	if sub == "" {
		return ErrDenied
	}
	return Update(c, l.Store, func(t Tx) error {
		var s subjectState
		if _, e := load(c, t.Get, "subject/"+sub, &s); e != nil {
			return e
		}
		if enabled != nil {
			if s.Disabled == !*enabled {
				return nil
			}
			s.Disabled = !*enabled
		}
		s.Revision = rand.Text()
		return put(c, t, "subject/"+sub, s)
	})
}

// Cleanup drains up to limit due entries per queue. Schedule from the host.
func (l Ledger) Cleanup(c context.Context, limit int) (int, error) {
	if limit < 1 || limit > 1000 {
		return 0, errors.New("cleanup limit must be 1..1000")
	}
	count := 0
	for _, kind := range []string{"p", "g", "t", "l", "lc", "st", "rt", "rf", "c", "dc", "du", "par", "dpop"} {
		prefix := "expiry/" + kind + "/"
		for i := 0; i < limit; i++ {
			advanced, removed := false, false
			e := Update(c, l.Store, func(t Tx) error {
				now := l.now()
				var n uint64
				if _, e := load(c, t.Get, prefix+"head", &n); e != nil {
					return e
				}
				k := prefix + strconv.FormatUint(n, 10)
				var d due
				ok, e := load(c, t.Get, k, &d)
				if e != nil || !ok || now.Before(d.At) {
					return e
				}
				key := kind + "/" + d.Key
				b, e := t.Get(c, key)
				if e == nil {
					var v struct {
						At, Expires time.Time
						Code        string
						Used        bool
					}
					if e = json.Unmarshal(b, &v); e != nil {
						return e
					}
					until := v.Expires
					if kind == "p" || kind == "l" || kind == "lc" {
						until = v.At.Add(interactionTTL)
					}
					if now.Before(until) {
						return nil
					}
					// A backfilled code may have been consumed since enqueue.
					// Direct device/exchange grants already expire with their token.
					if kind == "g" && v.Used && now.Before(until.Add(10*time.Minute)) {
						if _, err := t.Get(c, "e/"+d.Key+"/issued"); !errors.Is(err, ErrNotFound) {
							return err
						}
					}
					if e = t.Delete(c, key); e != nil {
						return e
					}
					if kind == "rf" && v.Code != "" {
						if e = t.Delete(c, "gf/"+v.Code); e != nil {
							return e
						}
					}
					removed = true
				} else if !errors.Is(e, ErrNotFound) {
					return e
				}
				if kind == "p" {
					if e = t.Delete(c, "confirmed/"+d.Key); e != nil {
						return e
					}
				}
				if e = t.Delete(c, k); e != nil {
					return e
				}
				advanced = true
				return put(c, t, prefix+"head", n+1)
			})
			if e != nil {
				return count, e
			}
			if !advanced {
				break
			}
			if removed {
				count++
			}
		}
	}
	return count, nil
}
