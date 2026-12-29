// Package authxly is a modular, composable, and zero-dependency core for
// OAuth 2.0, OpenID Connect, and SSO in Go across three protocol roles:
// Provider (AS/OP), Client (RP via contrib/oidcclient), and Resource (RS via resource/).
//
// # Choosing a provider
//
// Import contrib/fosite for a configured server or contrib/zitadel to reuse
// native OP storage. Keep their complete HTTP handlers for browser routes.
// [OAuth2Provider] and [OIDCProvider] can be consumed separately. [Provider]
// composes both. Embed it to override a single operation with a [Decorator].
// Use [EndpointMiddleware] to wrap selected methods with standard HTTP
// middleware. [Wrap] applies middleware to the entire HTTP handler.
//
// # State, reliability, and recovery
//
// Pass a distinct [Namespace] per tenant, issuer, and engine. Use [Update]
// for local transactional mutations. On [ErrCommitUnknown], never return
// a credential or replay issuance. [UpdateOnce] deduplicates local consumer
// work by immutable operation ID. Use [Checkpoint] and [Ready] to guard
// against stale snapshot rollbacks, [Ledger.Backfill] for legacy index
// migration, and [Ledger.Reclaim] for sharded exact-digest archival.
// The host schedules [Ledger.DrainEvents], [Ledger.RetryLogouts],
// [Ledger.DeliverLogoutJobs], and [Ledger.Cleanup] and owns retry policy.
package authxly
