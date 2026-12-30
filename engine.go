package authxly

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"time"
)

// Ledger combines transactional CRUD into protocol transitions.
// Assign a dedicated Store namespace to each issuer.
type Ledger struct {
	Registry ClientRegistry
	Store    Store
	Issuer   string
	Now      func() time.Time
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
	Code     string
	Family   string
	Audience string
	Scopes   []string
	Expires  time.Time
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
	Grant
	External, Standalone, Refresh bool
}

func (l Ledger) bindingCurrent(c context.Context, r Reader, b binding) (bool, error) {
	if ok, err := l.registered(c, r, b); err != nil || !ok || b.Standalone {
		return ok, err
	}
	if b.Subject == "" || b.ClientID == "" || b.GrantType == "" || b.Audience == "" || len(b.Scopes) == 0 {
		return false, nil
	}
	var sub subjectState
	if _, err := load(c, r, "subject/"+string(b.Subject), &sub); err != nil || sub.Disabled || sub.Revision != b.SubjectRevision {
		return false, err
	}
	return true, nil
}

func load(c context.Context, r Reader, k string, out any) (bool, error) {
	v, e := r.Get(c, k)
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
	if _, e := load(c, t, prefix+"tail", &n); e != nil {
		return e
	}
	if e := put(c, t, prefix+strconv.FormatUint(n, 10), due{key, at}); e != nil {
		return e
	}
	return put(c, t, prefix+"tail", n+1)
}

func blocked(c context.Context, r Reader, ref string) (bool, error) {
	_, e := r.Get(c, "f/"+ref)
	if e == nil {
		return true, nil
	}
	if !errors.Is(e, ErrNotFound) {
		return true, e
	}
	return archived(c, r, "f", ref, nil)
}

func validGrantInput(id, ref string, a Access, redirect string) bool {
	return id != "" && ref != "" && redirect != "" && a.Subject != "" && a.ClientID != "" && a.Audience != "" && len(a.Scopes) > 0
}

func (l Ledger) Begin(c context.Context, id, ref, proof, q string, at time.Time) error {
	if id == "" || ref == "" || l.Registry != nil {
		return ErrDenied
	}
	return l.Store.Update(c, func(t Tx) error {
		return l.startConsent(c, t, id, pending{Binding: binding{Standalone: true, Grant: Grant{SessionRef: SessionRef(ref), Issuer: l.Issuer}}, Ref: ref, Proof: proof, Query: q, At: at})
	})
}

// BeginAccess rejects ended sessions and captures both revisions in the
// same transaction as the pending consent and EventInteractionStarted.
func (l Ledger) BeginAccess(c context.Context, id, ref, proof, q string, at time.Time, a Access, redirect string) error {
	if !validGrantInput(id, ref, a, redirect) {
		return ErrDenied
	}
	cl, err := l.externalClient(c, a.ClientID)
	if err != nil {
		return err
	}
	return l.Store.Update(c, func(t Tx) error {
		p := pending{Ref: ref, Proof: proof, Query: q, At: at}
		return l.beginAccess(c, t, id, p, a, redirect, cl)
	})
}

func (l Ledger) beginAccess(c context.Context, t Tx, id string, p pending, a Access, redirect string, cl Client) error {
	b, ok, err := l.bind(c, t, p.Ref, a, redirect, GrantTypeAuthorizationCode, cl)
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

func (l Ledger) pendingCurrent(c context.Context, r Reader, p pending, ref string, now time.Time) (bool, error) {
	if p.Ref != ref || !now.Before(p.At.Add(interactionTTL)) {
		return false, nil
	}
	if valid, err := l.bindingCurrent(c, r, p.Binding); err != nil || !valid {
		return false, err
	}
	ended, err := blocked(c, r, p.Ref)
	return !ended && err == nil, err
}

func (l Ledger) Pending(c context.Context, id, ref, proof string) (string, time.Time, error) {
	var q string
	var auth Grant
	var at time.Time
	e := l.Store.View(c, func(r Reader) error {
		var p pending
		ok, e := load(c, r, "p/"+id, &p)
		if e != nil || !ok || p.Proof != proof {
			return e
		}
		if valid, e := l.pendingCurrent(c, r, p, ref, l.now()); e != nil || !valid {
			return e
		}
		q, at = p.Query, p.At
		auth = p.Binding.Grant
		return nil
	})
	if e != nil {
		return "", time.Time{}, e
	}
	if q != "" {
		if ok, err := l.externalGrantCurrent(c, auth); !ok {
			return "", time.Time{}, err
		}
	}
	return q, at, nil
}

func (l Ledger) pendingClientCurrent(c context.Context, id string) (bool, error) {
	if !l.external() {
		return true, nil
	}
	var p pending
	err := l.Store.View(c, func(r Reader) error {
		_, err := load(c, r, "p/"+id, &p)
		return err
	})
	if err != nil || p.Binding.ClientID == "" {
		return false, err
	}
	return l.externalGrantCurrent(c, p.Binding.Grant)
}

func (l Ledger) Approve(c context.Context, k, ref string, body []byte, id string) (bool, error) {
	return l.approve(c, k, ref, body, id, nil)
}

// ApproveScopes issues a grant for an explicit subset of the pending consent.
// An OpenID request must remain an OpenID request.
func (l Ledger) ApproveScopes(c context.Context, k, ref string, body []byte, id string, scopes []string) (bool, error) {
	if len(scopes) == 0 {
		return false, ErrDenied
	}
	return l.approve(c, k, ref, body, id, scopes)
}

func (l Ledger) approve(c context.Context, k, ref string, body []byte, id string, scopes []string) (bool, error) {
	if k == "" {
		return false, ErrDenied
	}
	if valid, err := l.pendingClientCurrent(c, id); !valid {
		return false, err
	}
	approved := false
	e := l.Store.Update(c, func(t Tx) error {
		approved = false
		now := l.now()
		var p pending
		ok, e := load(c, t, "p/"+id, &p)
		if e != nil || !ok {
			return e
		}
		if valid, e := l.pendingCurrent(c, t, p, ref, now); e != nil || !valid {
			return e
		}
		if scopes != nil {
			if !validSelection(scopes, p.Binding.Scopes) {
				return ErrDenied
			}
			p.Binding.Scopes = slices.Clone(scopes)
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
	b.ID = GrantID(k)
	if e := create(c, t, "g/"+k, grant{Binding: b, Ref: ref, Payload: body, Expires: now.Add(time.Minute)}); e != nil {
		return e
	}
	if e := enqueue(c, t, "g", k, now.Add(661*time.Second)); e != nil {
		return e
	}
	if !b.Standalone && b.ClientID != "" {
		if e := recordSessionParticipant(c, t, ref, string(b.Subject), string(b.ClientID)); e != nil {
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
	if ok, err := l.pendingClientCurrent(c, id); err != nil {
		return "", err
	} else if !ok {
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
	e = l.Store.Update(c, func(t Tx) error {
		var p pending
		ok, e := load(c, t, "p/"+id, &p)
		if e != nil {
			return e
		}
		now := l.now()
		if !ok || p.Proof != proof || !p.Binding.Standalone && redirect != p.Binding.RedirectURI {
			return ErrDenied
		}
		valid, err := l.pendingCurrent(c, t, p, ref, now)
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
	g, b, err := l.CodeGrant(c, k)
	return string(g.SessionRef), b, err
}

func (l Ledger) CodeGrant(c context.Context, k string) (Grant, []byte, error) {
	var auth Grant
	var payload []byte
	e := l.Store.View(c, func(r Reader) error {
		var g grant
		ok, e := load(c, r, "g/"+k, &g)
		if !ok || g.Revoked || !l.now().Before(g.Expires) {
			return e
		}
		if valid, e := l.bindingCurrent(c, r, g.Binding); !valid {
			return e
		}
		auth, payload = g.Binding.Grant, g.Payload
		return nil
	})
	if e != nil {
		return Grant{}, nil, e
	}
	if auth.ID != "" {
		if ok, err := l.externalGrantCurrent(c, auth); !ok {
			return Grant{}, nil, err
		}
	}
	return auth, payload, nil
}

// Both exchange paths must apply the same reuse and revocation rules.
func (l Ledger) consumeCode(c context.Context, t Tx, key, ref string, now time.Time) (grant, bool, error) {
	var g grant
	ok, err := load(c, t, "g/"+key, &g)
	if err != nil || !ok || g.Ref != ref || g.Revoked || !now.Before(g.Expires) || g.Binding.Issuer != l.Issuer || !g.Binding.Standalone && g.Binding.GrantType != GrantTypeAuthorizationCode {
		return grant{}, false, err
	}
	if valid, err := l.bindingCurrent(c, t, g.Binding); err != nil || !valid {
		return grant{}, false, err
	}
	if b, err := blocked(c, t, ref); err != nil || b {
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
	if k == "" || ref == "" || hash == "" {
		return false, ErrDenied
	}
	if l.external() {
		g, _, err := l.CodeGrant(c, k)
		if err != nil || g.ID == "" {
			return false, err
		}
	}
	issued := false
	e := l.Store.Update(c, func(t Tx) error {
		issued = false
		now := l.now()
		g, ok, e := l.consumeCode(c, t, k, ref, now)
		if !ok {
			return e
		}
		if e = create(c, t, "t/"+hash, token{Code: k, Audience: g.Binding.Audience, Scopes: g.Binding.Scopes, Expires: now.Add(599 * time.Second)}); e != nil {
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
	a, body, err := l.inspectAccess(c, k)
	return string(a.SessionRef), body, a.Expires, err
}

// InspectAccessToken resolves a live token without decoding protocol data.
func (l Ledger) InspectAccessToken(c context.Context, k string) (AccessToken, error) {
	a, _, err := l.inspectAccess(c, k)
	return a, err
}

func (l Ledger) inspectAccess(c context.Context, k string) (AccessToken, []byte, error) {
	var out AccessToken
	var protocol []byte
	err := l.Store.View(c, func(r Reader) error {
		now := l.now()
		var a token
		if ok, e := load(c, r, "t/"+k, &a); e != nil || !ok || !now.Before(a.Expires) {
			return e
		}
		var b binding
		if a.Family != "" {
			var rf refreshFamily
			if ok, e := load(c, r, "rf/"+a.Family, &rf); e != nil || !ok || rf.Code != a.Code {
				return e
			}
			if valid, e := l.familyActive(c, r, rf, now); !valid {
				return e
			}
			b = rf.Binding
			out.OfflineSurvivesLogout = rf.Offline && rf.OfflineSurvivesLogout
		} else {
			var g grant
			if ok, e := load(c, r, "g/"+a.Code, &g); e != nil || !ok || !g.Used || g.Revoked {
				return e
			}
			if valid, e := l.bindingCurrent(c, r, g.Binding); !valid {
				return e
			}
			if ended, e := blocked(c, r, g.Ref); ended {
				return e
			}
			b = g.Binding
			protocol = g.Payload
		}
		if b.ID != GrantID(a.Code) || !b.Standalone && (b.Audience != a.Audience || !scopeSubset(a.Scopes, b.Scopes)) {
			return nil
		}
		out.Grant = b.Grant
		out.Scopes = a.Scopes
		out.FamilyID = FamilyID(a.Family)
		out.Expires = a.Expires
		return nil
	})
	if err != nil || out.ID == "" {
		return AccessToken{}, nil, err
	}
	if ok, err := l.externalGrantCurrent(c, out.Grant); !ok {
		return AccessToken{}, nil, err
	}
	return out, protocol, nil
}

// RevokeToken conditionally removes one token, preserving its parent grant.
// owns must be a pure in-memory check; do not call the store from inside it.
func (l Ledger) RevokeToken(c context.Context, k string, owns func(Grant) bool) error {
	if owns == nil {
		return ErrDenied
	}
	return l.Store.Update(c, func(t Tx) error {
		now := l.now()
		var a token
		ok, e := load(c, t, "t/"+k, &a)
		if !ok || !now.Before(a.Expires) {
			return e
		}
		if a.Family != "" {
			var rf refreshFamily
			ok, e = load(c, t, "rf/"+a.Family, &rf)
			if !ok || rf.Code != a.Code || rf.Revoked || rf.Binding.Issuer != l.Issuer || !owns(rf.Binding.Grant) {
				return e
			}
		} else {
			var g grant
			ok, e = load(c, t, "g/"+a.Code, &g)
			if !ok || !g.Used || g.Revoked || g.Binding.Issuer != l.Issuer || !owns(g.Binding.Grant) {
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
	if ok, err := load(c, t, "gf/"+ref, &family); err != nil || !ok {
		return err
	}
	var rf refreshFamily
	if ok, err := load(c, t, "rf/"+family, &rf); err != nil || !ok || rf.Revoked {
		return err
	}
	if rf.Code != ref {
		return ErrDenied
	}
	rf.Revoked = true
	return put(c, t, "rf/"+family, rf)
}

func grantRevocation(c context.Context, r Reader, ref string) (bool, error) {
	for _, suffix := range []string{"/grant-revoked", "/reuse"} {
		var revoked bool
		if _, err := load(c, r, "e/"+ref+suffix, &revoked); err != nil || revoked {
			return revoked, err
		}
	}
	return false, nil
}

func (l Ledger) RevokeGrant(c context.Context, ref string) error {
	if ref == "" {
		return ErrDenied
	}
	return l.Store.Update(c, func(t Tx) error {
		var g grant
		ok, e := load(c, t, "g/"+ref, &g)
		if e != nil || g.Revoked {
			return e
		}
		if ok {
			e = revokeGrant(c, t, ref, &g)
		} else {
			// Older families have only issuance and revocation receipts.
			var issued bool
			if _, err := load(c, t, "e/"+ref+"/issued", &issued); err != nil || !issued {
				return err
			}
			if revoked, err := grantRevocation(c, t, ref); err != nil || revoked {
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
	return l.Store.Update(c, func(t Tx) error {
		if b, e := blocked(c, t, ref); b || e != nil {
			return e
		}
		return l.startLogout(c, t, ref, "", l.now())
	})
}

func (l Ledger) LookupClient(c context.Context, id string) (ClientView, bool, error) {
	if id == "" {
		return ClientView{}, false, nil
	}
	var v ClientView
	var found bool
	err := l.Store.View(c, func(r Reader) error {
		var err error
		v, found, err = clientAt(c, r, id, Client{})
		return err
	})
	if err != nil {
		return Client{}, false, err
	}
	return v, found, nil
}

// SaveClient creates with an empty revision or replaces the exact revision read.
// Each successful write invalidates outstanding grants for this client.
// A confidential client without browser or logout routes may omit RedirectURIs.
// Such a client cannot start an authorization code flow.
func (l Ledger) SaveClient(c context.Context, v ClientView) (ClientView, error) {
	if !v.valid() {
		return Client{}, ErrDenied
	}
	expected := v.Revision
	v = v.clone()
	v.Revision = rand.Text()
	e := l.Store.Update(c, func(t Tx) error {
		var old ClientView
		found, e := load(c, t, "client/"+v.ID, &old)
		if e != nil {
			return e
		}
		if found != (expected != "") || old.Revision != expected {
			return ErrConflict
		}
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
	return l.Store.Update(c, func(t Tx) error {
		var s subjectState
		if _, e := load(c, t, "subject/"+sub, &s); e != nil {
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
			e := l.Store.Update(c, func(t Tx) error {
				advanced, removed = false, false
				now := l.now()
				var n uint64
				if _, e := load(c, t, prefix+"head", &n); e != nil {
					return e
				}
				k := prefix + strconv.FormatUint(n, 10)
				var d due
				ok, e := load(c, t, k, &d)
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
