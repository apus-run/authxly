package ledger

import (
	"context"
	"time"

	"github.com/apus-run/authxly/internal/exchangegate"
	"github.com/apus-run/authxly/model"
	"github.com/apus-run/authxly/store"
)

// ExchangeIssue binds the policy result to the credential digests that were
// inspected before calling the policy. No actor claims are supplied by the host.
type ExchangeIssue struct {
	ClientRevision                   string
	GrantID                          model.GrantID
	AccessHash                       string
	SubjectTokenHash, ActorTokenHash string
	SessionRef                       model.SessionRef
	ClientID                         model.ClientID
	Subject                          model.SubjectID
	Audience                         string
	Scopes                           []string
	TTL                              time.Duration
	MaxChainDepth                    int
}

type ExchangeResult struct {
	Issued              bool
	IssuedAt, ExpiresAt time.Time
}

// PublishExchange rechecks both credentials in the issuing transaction.
// External directory calls must complete before taking the write lock.
func (l Ledger) PublishExchange(ctx context.Context, in ExchangeIssue) (ExchangeResult, error) {
	if in.GrantID == "" || in.AccessHash == "" || in.SubjectTokenHash == "" || in.SessionRef == "" || in.Subject == "" || in.TTL <= 0 {
		return ExchangeResult{}, model.ErrDenied
	}
	if l.external() {
		for _, hash := range []string{in.SubjectTokenHash, in.ActorTokenHash} {
			if hash == "" {
				continue
			}
			token, err := l.InspectAccessToken(ctx, hash)
			if err != nil || token.ID == "" {
				return ExchangeResult{}, err
			}
		}
	}
	cl, err := l.externalClient(ctx, in.ClientID)
	if err != nil {
		return ExchangeResult{}, err
	}
	var result ExchangeResult
	err = l.Store.Update(exchangegate.WithSubject(ctx, string(in.Subject)), func(tx store.Tx) error {
		result = ExchangeResult{}
		now := l.now()
		s := tokenSnapshot{reader: tx, now: now}
		source, _, err := l.resolveAccess(ctx, &s, model.Digest(in.SubjectTokenHash))
		if err != nil || source.ID == "" || source.SessionRef != in.SessionRef || source.Subject != in.Subject {
			return err
		}
		if !model.ScopeSubset(in.Scopes, source.Scopes) {
			return model.ErrDenied
		}
		parent := model.ParentRef{GrantID: source.ID, FamilyID: source.FamilyID, TokenHash: model.Digest(in.SubjectTokenHash), Depth: source.Parent.Depth + 1}
		if !(model.ExchangeConfig{MaxChainDepth: in.MaxChainDepth}).AllowsDepth(parent.Depth) {
			return model.ErrDenied
		}
		if in.ActorTokenHash != "" {
			actor, _, err := l.resolveAccess(ctx, &s, model.Digest(in.ActorTokenHash))
			if err != nil || actor.ID == "" || actor.Subject == "" || actor.ClientID == "" {
				return err
			}
			parent.ActorSubject, parent.ActorClientID = actor.Subject, actor.ClientID
		}
		a := model.Access{ClientRevision: in.ClientRevision, Subject: source.Subject, ClientID: in.ClientID, Audience: in.Audience, Scopes: in.Scopes}
		grant, valid, err := l.bind(ctx, tx, string(source.SessionRef), a, "", model.GrantTypeTokenExchange, cl)
		if err != nil || !valid {
			return err
		}
		grant.ID, grant.Parent = in.GrantID, parent
		ttl := min(in.TTL, source.Expires.Sub(now))
		if err := issueDirect(ctx, tx, grant, model.Digest(in.AccessHash), now, ttl); err != nil {
			return err
		}
		if err := l.emit(ctx, tx, model.EventTokenExchanged, in.AccessHash, now); err != nil {
			return err
		}
		result = ExchangeResult{Issued: true, IssuedAt: now, ExpiresAt: now.Add(ttl)}
		return nil
	})
	if err != nil {
		return ExchangeResult{}, err
	}
	return result, nil
}
