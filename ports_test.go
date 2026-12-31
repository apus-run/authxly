package authxly_test

// These contracts also run unchanged in an independent consumer. Declare
// extension points explicitly: embedding the live interfaces would make an
// added method appear on both sides and conceal broken implementations.
import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/model"
	port "github.com/apus-run/authxly/store"
)

type registryContract interface {
	Client(context.Context, ax.ClientID) (ax.Client, error)
	VerifySecret(context.Context, ax.ClientID, string) error
}

type sessionContract interface {
	Active(context.Context, ax.SessionRef, ax.SubjectID) (bool, error)
}

type policyContract interface {
	Decide(context.Context, ax.Access) (ax.Decision, error)
}

type consentContract interface {
	Find(context.Context, ax.ConsentKey) (ax.RememberedConsent, bool, error)
	Save(context.Context, ax.ConsentKey, ax.RememberedConsent) error
	Delete(context.Context, ax.ConsentKey) error
}

type keysContract interface {
	Keys(context.Context) ([]ax.PublicKey, error)
	SigningKey(context.Context) (ax.SigningKey, error)
}

type queueReaderContract interface {
	Jobs(context.Context, port.QueueQuery) ([]port.Job, error)
	QueueSize(context.Context, string) (uint64, error)
}

type queueTxContract interface {
	Enqueue(context.Context, string, time.Time, []byte) error
	Claim(context.Context, port.Claim) ([]port.Job, error)
	Ack(context.Context, port.Job, time.Time) error
	Release(context.Context, port.Job, time.Time) error
}

type stateReaderContract interface {
	Get(context.Context, string) ([]byte, error)
}

type stateTxContract interface {
	stateReaderContract
	Set(context.Context, string, []byte) error
	Delete(context.Context, string) error
	Expire(context.Context, string, time.Time) error
}

type readerContract interface {
	queueReaderContract
	Grant(context.Context, ax.GrantID) (ax.Grant, error)
	GrantByFamily(context.Context, ax.FamilyID) (ax.Grant, error)
	Token(context.Context, model.Digest) (model.Token, error)
	Interaction(context.Context, ax.InteractionID) (model.Interaction, error)
	Grants(context.Context, ax.GrantQuery) (ax.GrantPage, error)
	State() port.StateReader
}

type txContract interface {
	queueTxContract
	readerContract
	CreateGrant(context.Context, ax.Grant) error
	ActivateGrant(context.Context, model.Activation) error
	RevokeGrant(context.Context, model.GrantRevocation) error
	CreateToken(context.Context, model.Token) error
	ConsumeToken(context.Context, model.Digest, time.Time) error
	RevokeToken(context.Context, model.Digest, time.Time) error
	PutInteraction(context.Context, model.Interaction) error
	DeleteInteraction(context.Context, ax.InteractionID) error
	AppendEvent(context.Context, ax.Event) error
	StateTx() port.StateTx
}

type storeContract interface {
	DeleteExpired(context.Context, time.Time, int) (int, error)
	View(context.Context, func(ax.Reader) error) error
	Update(context.Context, func(ax.Tx) error) error
}

// Both implementations and callers must remain source-compatible.
func sameMethods[Public, Frozen any](t *testing.T) {
	t.Helper()
	got, want := reflect.TypeFor[Public](), reflect.TypeFor[Frozen]()
	if got.Kind() != reflect.Interface || !got.Implements(want) || !want.Implements(got) {
		t.Errorf("%v: method set differs from %v", got, want)
	}
}

func TestStoreContracts(t *testing.T) {
	sameMethods[ax.Store, storeContract](t)
	sameMethods[ax.Reader, readerContract](t)
	sameMethods[ax.Tx, txContract](t)
	sameMethods[port.QueueReader, queueReaderContract](t)
	sameMethods[port.QueueTx, queueTxContract](t)
	sameMethods[port.StateReader, stateReaderContract](t)
	sameMethods[port.StateTx, stateTxContract](t)
}

func TestHostContracts(t *testing.T) {
	sameMethods[ax.ClientRegistry, registryContract](t)
	sameMethods[ax.SessionStatus, sessionContract](t)
	sameMethods[ax.Policy, policyContract](t)
	sameMethods[ax.ConsentStore, consentContract](t)
	sameMethods[ax.KeySet, keysContract](t)
}

// The API snapshot records each variable's type, but it cannot detect a
// newly allocated sentinel with the same name and message.
func TestErrorContracts(t *testing.T) {
	for _, pair := range [][2]error{
		{ax.ErrInvalid, model.ErrInvalid},
		{ax.ErrDenied, model.ErrDenied},
		{ax.ErrNotFound, model.ErrNotFound},
		{ax.ErrDuplicate, model.ErrDuplicate},
		{ax.ErrConflict, model.ErrConflict},
		{ax.ErrCommitUnknown, model.ErrCommitUnknown},
		{ax.ErrNoLogoutTarget, model.ErrNoLogoutTarget},
	} {
		if !errors.Is(fmt.Errorf("adapter: %w", pair[0]), pair[1]) || !errors.Is(fmt.Errorf("store: %w", pair[1]), pair[0]) {
			t.Errorf("error no longer crosses the package boundary: %v", pair[0])
		}
	}
	if ax.IsDenied(errors.Join(ax.ErrDenied, model.ErrCommitUnknown)) {
		t.Fatal("an unknown commit must not be classified as a denial")
	}
}
