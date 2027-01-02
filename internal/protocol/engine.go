package protocol

import (
	"context"
	"time"

	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/model"
)

// Engine is the subset of transactional transitions used by the official adapters.
// No registration management, worker configuration or raw store is exposed.
type Engine interface {
	ApproveScopes(c context.Context, k, ref string, body []byte, id string, scopes []string) (bool, error)
	ApproveSilent(c context.Context, k, ref string, body []byte, a model.Access, redirect string) (bool, error)
	ApproveSilentFromLogin(c context.Context, loginID, browser, k, ref string, body []byte, a model.Access, redirect string) (bool, error)
	BeginDevice(c context.Context, deviceHash, userCode string, client model.Client, audience string, scopes []string, ttl, interval time.Duration) error
	CodeGrant(ctx context.Context, id string) (model.Grant, []byte, error)
	ConsumeAuthRequest(c context.Context, uriHash string, client model.Client) (string, bool, error)
	ConsumeDPoP(c context.Context, in model.DPoPVerifyInput) (model.DPoPProof, error)
	InspectAccessToken(ctx context.Context, key string) (AccessToken, error)
	PeekRefresh(c context.Context, refreshHash string) (RefreshGrant, bool, bool, error)
	PollDeviceChecked(c context.Context, deviceHash, clientID, accessHash string, accessTTL time.Duration, check func(model.DeviceStatus, model.Grant) error) (DevicePollResult, error)
	Publish(ctx context.Context, k, ref, hash string) (bool, error)
	PublishExchange(ctx context.Context, in ExchangeIssue) (ExchangeResult, error)
	PublishService(c context.Context, in ServiceIssue) (bool, error)
	PublishWithRefresh(ctx context.Context, in RefreshIssue) (bool, error)
	PushAuthRequest(c context.Context, uriHash string, client model.Client, query string, ttl time.Duration) (time.Time, error)
	RotateRefresh(c context.Context, in Rotation) (RefreshGrant, bool, error)
	LookupDeviceByUserCode(c context.Context, userCode string) (DeviceRequest, bool, error)
	DecideDevice(c context.Context, state DeviceRequest, who *model.Identity, scopes []string) error
}

func (h Host) Engine() Engine {
	return ledger.Ledger{Store: h.Store, Issuer: h.Issuer, Registry: h.ClientRegistry}
}

type AccessToken = ledger.AccessToken
type DeviceRequest = ledger.DeviceRequest
type ExchangeIssue = ledger.ExchangeIssue
type ExchangeResult = ledger.ExchangeResult
type RefreshIssue = ledger.RefreshIssue
type RefreshGrant = ledger.RefreshGrant
type Rotation = ledger.Rotation
type ServiceIssue = ledger.ServiceIssue
type DevicePollResult = ledger.DevicePollResult
