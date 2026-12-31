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
// Pass [EndpointMiddleware] at construction for named endpoints.
// [Wrap] applies standard middleware to the entire HTTP handler.
// [Dependencies] groups [Browser], [Tokens] and [Extensions].
//
// [NewInteractions] is for trusted login and consent code. Standard
// server-rendered pages can use [FormUI] and [FormPrompt] directly.
//
// # State, reliability, and recovery
//
// Use a dedicated store per tenant, issuer, and engine. KV-backed stores
// can use storage/kv.Namespace. [Store.View] reads a snapshot of [Grant],
// [Token] and [Interaction]. [Store.Update] commits transitions and events
// together. [Store.DeleteExpired] bounds cleanup across record types.
// On [ErrCommitUnknown], never return
// a credential or replay issuance. [UpdateOnce] deduplicates local consumer
// work by immutable operation ID. Use [Checkpoint] and [Ready] to guard
// against stale snapshot rollbacks, [Admin.Backfill] for legacy index
// migration, and [Admin.Reclaim] for sharded exact-digest archival.
// [NewAdmin] binds management to an issuer and store. Use [Admin.Worker]
// for scheduled maintenance or call [Worker.RunOnce] from the host.
package authxly
