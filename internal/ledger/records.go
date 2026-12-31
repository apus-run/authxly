package ledger

import (
	"slices"
	"time"
)

// Digest is a storage identifier supplied by the protocol adapter, never a
// bearer credential. All credential kinds share the same identifier space.
type Digest string
type InteractionID string
type TokenKind uint8

const (
	KindCode TokenKind = iota + 1
	KindAccess
	KindRefresh
	KindService
)

// Token stores the exact audience and permissions of this credential.
// Service tokens have no user grant. Only codes carry opaque protocol data.
type Token struct {
	Digest                           Digest
	Kind                             TokenKind
	GrantID                          GrantID
	Scopes                           []string
	Audience                         string
	IssuedAt, ExpiresAt, RetainUntil time.Time
	UsedAt, RevokedAt                time.Time
	Payload                          []byte
	// Service credentials are bound to a registered machine identity.
	ClientID                              ClientID
	ClientRevision, SecurityEpoch, Issuer string
	External                              bool
}

// Continuation is a short-lived decision waiting for the originating browser.
type Continuation struct {
	AuthTime            time.Time
	Subject, SessionRef string
	Deny                bool
	Decision            GrantDecision
}

// Interaction holds exactly one browser step. A trusted decision rotates
// its identifier and preserves the deadline. Provider confirmation is in place.
type Interaction struct {
	Resume               *Continuation `json:",omitempty"`
	ID                   InteractionID
	CreatedAt, ExpiresAt time.Time
	Login                *LoginState   `json:",omitempty"`
	Consent              *ConsentState `json:",omitempty"`
	Logout               *LogoutState  `json:",omitempty"`
}

// ConsentState carries a proposed grant until the user selects scopes.
type ConsentState struct {
	Grant        Grant
	Proof, Query string
	Confirmation *Confirmation `json:",omitempty"`
}

// Validate rejects ambiguous steps or conflicting time anchors.
func (i Interaction) Validate() error {
	if i.ID == "" || i.CreatedAt.IsZero() || !i.ExpiresAt.After(i.CreatedAt) {
		return ErrInvalid
	}
	if c := i.Resume; c != nil {
		if c.Subject == "" || c.SessionRef == "" || i.Logout != nil {
			return ErrInvalid
		}
		if i.Login != nil && (c.AuthTime.IsZero() || c.Deny || len(c.Decision.Scopes) != 0) {
			return ErrInvalid
		}
		if p := i.Consent; p != nil && (c.Subject != string(p.Grant.Subject) || c.SessionRef != string(p.Grant.SessionRef) || !c.Deny && !c.Decision.ValidFor(p.Grant.Scopes)) {
			return ErrInvalid
		}
	}
	switch {
	case i.Login != nil && i.Consent == nil && i.Logout == nil && i.Login.At.Equal(i.CreatedAt):
	case i.Logout != nil && i.Consent == nil && i.Login == nil && i.Logout.At.Equal(i.CreatedAt):
	case i.Consent != nil && i.Login == nil && i.Logout == nil && i.Consent.Grant.SessionRef != "":
	default:
		return ErrInvalid
	}
	return nil
}

// Confirmation binds one native provider callback to the approved session.
type Confirmation struct {
	Verifier   Digest
	SessionRef SessionRef
	Decision   GrantDecision
}

// Activation fixes the grant lifetime once, when a code is first redeemed.
type Activation struct {
	GrantID                        GrantID
	At, ExpiresAt                  time.Time
	FamilyID                       FamilyID
	Offline, OfflineSurvivesLogout bool
}

type GrantRevocation struct {
	GrantID GrantID
	At      time.Time
	Reason  string
}

// GrantQuery selects an intersection of owners. An empty selector matches
// nothing. Cursor is opaque and bound to the filter. Limit defaults to 50.
type GrantQuery struct {
	Issuer     string
	Subject    SubjectID
	ClientID   ClientID
	SessionRef SessionRef
	Cursor     string
	Limit      int
}
type GrantPage struct {
	Grants []Grant
	Next   string
}

func (q GrantQuery) Match(g Grant) bool {
	return (q.Subject != "" || q.ClientID != "" || q.SessionRef != "") &&
		(q.Issuer == "" || q.Issuer == g.Issuer) && (q.Subject == "" || q.Subject == g.Subject) && (q.ClientID == "" || q.ClientID == g.ClientID) && (q.SessionRef == "" || q.SessionRef == g.SessionRef)
}

// GrantDecision requires an explicit, nonempty selection.
type GrantDecision struct {
	Scopes            []string
	Remember, Offline bool
}

func validSelection(scopes, offered []string) bool {
	return ScopeSubset(scopes, offered) && (!slices.Contains(offered, "openid") || slices.Contains(scopes, "openid"))
}

// ValidFor checks the selected scopes and separate offline consent against the offer.
func (d GrantDecision) ValidFor(offered []string) bool {
	return validSelection(d.Scopes, offered) && d.Offline == slices.Contains(d.Scopes, "offline_access")
}
