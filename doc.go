// Package authxly is a modular, composable, and zero-dependency core for
// OAuth 2.0, OpenID Connect, and SSO in Go across three protocol roles:
// Provider (AS/OP), Client (RP via contrib/oidcclient), and Resource (RS via resource/).
//
// # Choosing a provider
//
// For client_credentials only, contrib/fosite.NewService serves OAuth
// endpoints without a browser login or signing key. For browser flows,
// use contrib/fosite.New or import contrib/zitadel to reuse
// native OP storage. Keep their complete HTTP handlers for browser routes.
// [OAuth2Provider] and [OIDCProvider] can be consumed separately. [Provider]
// composes both. Embed it to override a single operation with a [Decorator].
// Use [EndpointMiddleware] to wrap selected methods with standard HTTP
// middleware. [Wrap] applies middleware to the entire HTTP handler.
//
// # State, reliability, and recovery
//
// Pass a distinct [Namespace] per tenant, issuer, and engine. Use [Store.View]
// to read a snapshot and [Store.Update] for transactional changes. On [ErrCommitUnknown], never return
// a credential or replay issuance. [UpdateOnce] deduplicates local consumer
// work by immutable operation ID. Use [Checkpoint] and [Ready] to guard
// against stale snapshot rollbacks, [Ledger.Backfill] for legacy index
// migration, and [Ledger.Reclaim] for sharded exact-digest archival.
// The host schedules [Ledger.DrainEvents], [Ledger.RetryLogouts],
// [Ledger.DeliverLogoutJobs], and [Ledger.Cleanup] and owns retry policy.
package authxly
