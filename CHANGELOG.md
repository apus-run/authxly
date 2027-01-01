# Changelog

All notable changes to `authxly` are documented in this file.

## [1.2.1] - Unreleased

- Queue concurrent token exchanges for the same subject before starting KV transactions. The queue is local to one store and partition. Overflow and internal timeouts fall back to normal transaction validation.
- Serialize memory snapshot publication per partition. Readers and transaction callbacks continue to run without the publication lock.
- Keep the public API, stored data and retry policy unchanged. Drain in-flight operations before switching processes or rolling back to v1.2.0.

## [1.2.0] - Unreleased

- Add `Config.Resources` and `fosite.ServiceConfig.Resources`. Fosite accepts one absolute, fragment-free resource URI per request. A missing parameter uses the default audience or inherits the original grant.
- Expose the stored audience through `Prompt.Audience`, including `FormPrompt`. Use keyed literals for all three extended structs. Bind browser proofs, consent, policy and claims to the selected resource.
- Validate URI components and IP literals. Reject invalid targets without issuing credentials. Keep ID Tokens addressed to the client, UserInfo restricted to the default audience, and token exchange and ZITADEL behavior unchanged.
- Upgrade all processes before enabling additional resources. [Plan the v1.1.0 rollback](docs/API_FREEZE.md#v120-候选版) before accepting traffic.

## [1.1.0] - Unreleased

- Append client grant indexes to per-client queues in the grant transaction. Keep subject and session lists. MySQL locks queue order rows before validating the publication read set.
- Validate persisted Redis point hits and unfiltered full pages against `claimRev` when appends cannot change the result. Keep full validation for readiness filters, misses, partial pages, counts and reads affected by staged operations. Independent ID lookups during batch cleanup tolerate pure appends.
- Add `WorkerConfig.Concurrency` for up to 32 callbacks per delivery queue. Zero and one keep serial delivery. Use keyed config literals. The worker accounts for time spent acquiring leases and waits for callbacks on cancellation. It retains concurrent session commit errors even when another acknowledgement fails.
- **Upgrade through v1.0.2 first.** After the first queue index write, v1.0.2 is the minimum rollback version. See the [upgrade guide](docs/API_FREEZE.md#v110-候选版).

## [1.0.2] - Unreleased

- Read, revoke and clean up client grants across queue and linked-list indexes. New grants still use the list. Existing cursors resume on the list. The new queue cursor preserves unsigned 64-bit positions and survives deletion of previously scanned jobs.
- Reserve only `index/client/v1/` followed by exactly 64 lowercase hexadecimal digits. Run the [read-only inventory check](docs/API_FREEZE.md#v102-切换与回退) before the first cutover. Once a queue index has been written, v1.0.2 is the oldest compatible writer and cleaner.
- Redis writes `claimRev` on leases, releases and removals alongside `rev`. All reads still validate `rev`. No public API or SQL schema changes.

## [1.0.1] - Unreleased

- Keep draining full Worker batches after isolated callback failures. Pause each delivery queue after ten consecutive acknowledged failures and probe one item at a time. Storage failures back off separately. RunOnce and the default per-item retry budget are unchanged.
- Limit Redis and default KV cleanup transactions to 20 expiry candidates. Memory and SQL retain a single transaction. A later failure can return a nonzero confirmed deletion count together with an error. Unknown commits are excluded from the count and never replayed automatically.
- Add separate approval, token exchange and expiry benchmarks. Keep public Go declarations and storage formats unchanged.

## [1.0.0] - 2026-12-31

- Keep the public Go API, module paths, minimum Go versions and storage formats of v1.0.0-rc.2.
- Include both release candidates in the upgrade and rollback matrix. See the [compatibility policy](docs/API_FREEZE.md) and [release checks](docs/RELEASE_CANDIDATE.md).

## [1.0.0-rc.2] - 2026-12-31

- Stop back-channel logout delivery at any redirect. Register the final HTTPS URL. Only HTTP 200 and 204 acknowledge delivery.
- Reject missing OIDC success callbacks before consuming state. Distinguish misconfigured Authnly sessions from inactive sessions and fail closed for typed-nil host dependencies.
- Reject extra PAR parameters outside signed requests. Apply the same limit to numeric and string max_age. Check RSA public components before narrowing the exponent. Honor subsecond introspection skew.
- Check SQL queue counts and unchanged MySQL leases. Order equal expiry times by key in memory and reuse repeated Redis point reads inside each snapshot.
- Keep public Go signatures, minimum toolchain declarations and persisted records unchanged.

## [1.0.0-rc.1] - 2026-12-31

- Freeze the public Go API of all eight modules at v0.10.2. Module paths, minimum Go versions and storage layouts are unchanged.
- Compare the release snapshot and compiler exports against a pinned baseline. Check both callers and implementers in an independent Go project.
- Run unchanged v0.10.x host code with the candidate dependencies before rehearsing cutover and rollback. See the [freeze policy](docs/API_FREEZE.md).

## [0.10.2] - 2026-12-31

- After a small backward clock step, close the read snapshot and wait up to 100 ms before rechecking a user access or refresh token once. Preserve revocation on reuse of a consumed refresh token.
- Pin the upstream Ristretto revision used with Fosite and remove the retraction exception. See [dependency checks](docs/DEPENDENCIES.md).
- Exercise clock rollback across six stores, concurrent JWKS reads during periodic refresh and unchanged v0.10.1 host upgrades. See [stability checks](docs/STABILITY.md).

## [0.10.1] - 2026-12-31

- Queue SQLite publication per Store after releasing the read snapshot. Reuse SQL transaction contexts and repeated point reads. Public signatures and storage layouts are unchanged.
- Verify dependency selections and upstream retractions across ten modules. Track the [Fosite cache dependency](docs/DEPENDENCIES.md) explicitly.
- Check unchanged v0.10.0 host builds and in-place rollback. Add [multi-store runs and recovery drills](docs/STABILITY.md) for PostgreSQL promotion, Redis restart and idempotent delivery.

## [0.10.0] - 2026-12-31

- **Breaking**. Create an Authority with New(Config) and share it between the provider, interactions, device verification, admin and workers. Fosite extensions belong to its HTTP config. Fosite signing uses a single KeySet.
- Define records in model and transactional ports in store. Use typed IDs for client metadata, decisions and session callbacks. Registration and queue configuration errors are distinguishable from authorization denials.
- Use Outbox and Maintenance for delivery, dead letters and offline administration. SQL, Redis and custom KV constructors now return errors.
- Check public Go types across all eight modules. See [migration and rollback](tasks/spec-authxly-api-migration.md#v0100-升级与回退).

## [0.9.0] - 2026-12-31

- **Breaking**. Internalize Ledger and issuance inputs. Use Admin for management, Consents and DeliverOrdered. Replace ClientView with Client. An omitted directory selects the local store.
- Split trusted Interactions from FormInteractions. Login and consent resume once in the original browser. Reserve the issuer-relative /interaction/resume endpoint. Use FormPrompt for HTTP pages.
- Require the displayed request ID, identity, explicit scopes and live policy checks for device approval. Add AllowLookup for host rate limiting and typed denial reasons for diagnostics.
- Preserve the v0.8.0 long-lived storage layout. Drain pending interactions before switching. See [migration and rollback](tasks/spec-authxly-api-migration.md#v090-升级与回退).

## [0.8.0] - 2026-12-31

- **Breaking**. Reader and Tx include transactional queues. The KV backend now owns namespaces, expiration indexes and ordered jobs. Remove WithLockKey, WithLockTTL and ErrLockLost. Upgrade all modules together using a fresh partition. See [migration and rollback](tasks/spec-authxly-api-migration.md#v080-存储升级与回退).
- Replace the partition-wide write lock and Redis read lease with snapshot reads and bounded optimistic retries. Only confirmed storage conflicts may replay a callback. Unknown commits require reconciliation.
- Check lease ownership and expiry on acknowledgement. Ordered delivery waits for the head. Managed delivery skips deferred or leased work. Observation.Attempts counts callback attempts.
- Add storage conformance checks and a four-stage protocol benchmark reporting latency percentiles and retries.

## [0.7.0] - 2026-12-30

- **Breaking**. Remove TokenExchangeDecision.Act. PublishExchange requires source digests and returns ExchangeResult. Upgrade Fosite and core together. See the [migration guide](tasks/spec-authxly-api-migration.md#v070-升级与回退).
- Cap exchanged credentials at source expiry, recheck the source and actor during issuance, and follow the source lineage during validation. Delegated introspection includes the verified actor chain. The default depth limit is three.
- Separate optimistic registration revisions from SecurityEpoch. Compatible client edits preserve active grants. Disabling a client, changing its type or calling Admin.RevokeClientGrants rotates the epoch.
- Reclaim session participants and expired upstream login state. Add Admin.SetEventRecording and oidcclient.Client.Cleanup. The default upstream HTTP client has a ten-second timeout.

## [0.6.1] - 2026-12-30

- **Behavior change (WRK-2)**. Worker.Run now continues after failures by default and returns the cancellation cause on shutdown. Set StopOnError for the previous exit policy. Callbacks for different queues can run concurrently. RunOnce retains its ordered, single-pass behavior.
- Drain full successful batches immediately. Limit exponential backoff per queue with MaxBackoff. Failed session ends and back-channel notifications move to the tail with per-item retry delays and never enter dead letters. Add WorkReport.Backlog, Admin.Discard and bounded fallback logging.
- Preserve local client checks across Observer.Store changes. Existing credentials and remembered consents still use the current registration revision. See the [upgrade notes](tasks/spec-authxly-api-migration.md#v061-升级与回退).

## [0.6.0] - 2026-12-30

- **Breaking**. Upgrade all imported Authxly modules together. Use a fresh storage partition and plan for reauthorization. Keep the old partition frozen through the read-only trial.

- Replace byte-oriented protocol transactions with Grant, Token and Interaction operations. Read the [migration guide](tasks/spec-authxly-api-migration.md#v060-接入与回退) before switching stores. Existing credentials require reauthorization.
- Share the KV adapter, ownership indexes and bounded expiry heap across memory, SQL and Redis. Move namespacing and encryption to storage/kv. Direct store tests take a factory.
- Add paginated Admin.Grants and Admin.RevokeGrants. Keep effective permissions separate from the approved ceiling. Cap access token lifetimes at the grant deadline.

## [0.5.0] - 2026-12-30

- Upgrade the root and all imported Authxly modules to `v0.5.0` together. Before downgrading, resolve or separately archive deferred events and dead letters. See the [migration guide](tasks/spec-authxly-api-migration.md#v050-接入与回退).

- Worker retries failed outbox events with persistent backoff and isolates dead letters. Requeue preserves the event ID. Consumers requiring strict ordering can keep Ledger.DeliverEvents.
- Add structured endpoint, store and worker observations with a standard slog adapter.
- Both ledger providers support context-aware remote signing and path-based HTTPS issuers. Hosts should use the provided form action paths and separate storage namespaces.
- Add reproducible storage benchmarks for memory, SQLite, miniredis and PostgreSQL.

## [0.4.0] - 2026-12-30

- **Breaking**. Upgrade the root and all imported Authxly modules to `v0.4.0` together. Both providers return HTTP handlers. Pass named endpoint middleware at construction. The old provider interfaces, method decorators and routing helpers have been removed.
- Group interactive dependencies under Browser, Tokens and Extensions. Register one Claims source. Machine-only applications use `fosite.ServiceConfig`.
- Manage local registrations and revoke grants or sessions with `NewAdmin`. Use `Admin.Worker` for scheduled or manual maintenance. Event delivery rejects conflicting issuers. The former DrainEvents and RetryEndSession entry points are removed.
- Use `fosite.NewDevices` and `fosite.NewLogoutNotifier` independently of HTTP serving. See the [migration table](tasks/spec-authxly-api-migration.md#第四阶段必改项).

## [0.3.0] - 2026-12-30

- **Breaking**. Upgrade the root and all imported Authxly modules to v0.3.0 together. Replace the previous login and consent callbacks with `Dependencies.UI`, implement `Policy.Decide` for custom policies and restart pending interactions. Follow the [upgrade and rollback guide](tasks/spec-authxly-api-migration.md).

- Use `FormUI(path, render)` for HTML forms. Custom UIs pass the binding from `Bind(r)` directly to interaction methods.
- Fosite and the ZITADEL ledger adapter share a host-provided UI and the [Interactions API](interaction.go). Login recovery uses a same-origin POST. Approval requires selected scopes, with explicit opt-in for remembered and offline consent.
- Policies can narrow the offer. Existing boolean functions work through `PolicyFunc`. Both engines use the approved scopes and forward trusted authentication facts to ID tokens. See the [migration guide](tasks/spec-authxly-api-migration.md#第三阶段必改项).

## [0.2.0] - 2026-12-30

- Upgrade the root and all imported Authxly modules together. Typed grants, explicit client grant types, a single client registry and callback-based storage transactions are breaking changes. Follow the [migration guide](tasks/spec-authxly-api-migration.md) and reauthorize in a fresh namespace.
- ZITADEL discovery with Authxly storage now advertises only the code flow and Basic client authentication. It omits unsupported device, offline, request object and back-channel capabilities while preserving custom scopes and routes. Native OP discovery is unchanged.
- Includes the administrative logout fix from RC.2. The stable release checks cover both engines, storage contracts and rollback from the new version.

## [0.2.0-rc.2] - 2026-12-30

- Administrative session revocation now records pending work and emits `session.ended` only when the host completes logout. Duplicate acknowledgements do not emit another event.
- Recovery recognizes older administrative jobs that only have a `logout/` marker. Their original completion event is preserved.
- Pin the root and all imported submodules to the same candidate. The [migration drill](docs/RELEASE_CANDIDATE.md#55-旧宿主迁移与回退演练) checks the released modules without local replacements.

## [0.2.0-rc.1] - 2026-12-30

- All eight public Go modules share this release candidate. Pin each imported module explicitly.
- Breaking changes include typed grants, a single client registry with explicit grant types, and callback-based storage transactions.
- The new `storetest` package checks snapshot consistency, rollback, cancellation, retry and ambiguous commit handling.
- Use a fresh storage namespace and reauthorize clients. Read the [migration guide](tasks/spec-authxly-api-migration.md) before upgrading.

## [0.1.3] - 2026-12-30

- Core and Fosite keep refresh grants revoked after cleanup and enforce the actual scope of each refreshed access token.
- Fosite validates device approvals before issuance. Use `(*fosite.Provider).ApproveDevice` for new approvals.
- Token exchange checks the requested audience and source scopes. Device and exchange tokens support introspection and revocation.
- Fosite records DPoP proofs after client authentication and returns HTTP 503 when the commit outcome is unknown.
- Review the [upgrade steps](docs/SPEC.md#10-事件与恢复) before switching nodes.

## [0.1.2] - 2026-12-29

- Return HTTP 503 on logout when the host login lookup fails. Preserve pending confirmations and skip session termination until the lookup succeeds.

## Public submodules v0.1.0 - 2026-12-29

- Added `fosite.NewService` for client credentials without browser callbacks, redirects or signing keys.
- Removed DPoP discovery advertising. Token endpoint proof checks and replay prevention remain available. Tokens remain Bearer without DPoP key binding.
- Pinned the seven public submodules to core v0.1.1 and the Fosite test dependency to storage/db v0.1.0.
- Kept dynamic client lookups outside revocation transactions and propagated the request context during introspection.
- Return HTTP 503 without credentials when a service token commit has an unknown outcome.

## [0.1.1] - 2026-12-29

- Added `EndpointMiddleware` to wrap individual provider methods while preserving browser routes.
- Preserved the original login deadline when resuming consent and rejected pending consent after logout.
- Allowed confidential clients without browser or logout routes to register without a redirect URI.
- Extended the frozen contract check to `Store` and `Tx`. The root module still uses only the standard library.

## [0.1.0] - 2026-12-28

### Added

- **Frozen Core Contracts (Zero External Dependencies)**:
  - `OAuth2Provider` (2 methods), `OIDCProvider` (3 methods), `Provider` composition, explicit route dispatch, and `Store`/`Tx` (6 methods) in root module `github.com/apus-run/authxly`.
  - Public zero-dependency provider contract test suite (`providertest/`), Resource Server middleware & RFC 7662 introspection (`resource/`), and reference in-memory store (`storage/memory/`).
- **P0 Core Protocol, SSO & Reliability Kernel (M1.1–M1.7.1)**:
  - Authorization Code + S256 PKCE + `iss` parameter, OIDC ID Token & UserInfo with scope-gated profile claims, RFC 7662 Introspection & RFC 7009 Revocation, RP-Initiated Logout, multi-tab browser binding, and dynamic `ClientView` / subject / grant lifecycle management.
  - Reliability primitives: `ErrCommitUnknown` reconciliation (`Committed`, `UpdateOnce`), `Checkpoint`/`Ready`/`ReadyHandler`, `Backfill`/`Reclaim`, lease-based `DrainEvents`/`RetryLogouts`, and `ProtectStore` (AES-256-GCM at-rest encryption).
- **P1 Core OAuth 2.0 & OIDC Extensions (M2.1–M2.5)**:
  - `client_credentials` machine-to-machine tokens (`AllowMachine`, `PublishService`, `InspectServiceToken`, `RevokeServiceToken`).
  - `refresh_token` rotation with reuse-detection family revocation (`RefreshConfig`, `PublishWithRefresh`, `RotateRefresh`).
  - RFC 8252 public clients (loopback ephemeral port & reverse-DNS private-use URI schemes) with RFC 8252 §8.6 consent enforcement.
  - `ConsentStore` remembered consent with TTL and `prompt=none` / `prompt=consent` handling.
  - OIDC Back-Channel Logout 1.0 (`SessionID`, `BackChannelLogoutClaims`, `DeliverLogoutJobs`, `DeliverBackChannelHTTP`).
- **P2 Federation, Key/Claims/Client Extensibility & FAPI Extensions (M3–M7 + RFC 8628/8693/9126/9449/9101)**:
  - Upstream OIDC RP adapter (`contrib/oidcclient`) with strict `(Issuer, Subject)` explicit account linking (`StoreLinker`, no email auto-merge).
  - Dynamic `KeySet` (`StaticKeySet`, `ResolveSigningKey`, `ResolvePublicKeys`, multi-alg `RS256`/`ES256`/`EdDSA`) and `ClaimsSource` with 19-field reserved claim protection.
  - Decoupled dynamic client lookup (`LookupClient`) and salted HMAC-SHA256 secret overlap rotation (`ClientAuthenticator`, `HashClientSecret`, `VerifyClientSecrets`, `SaveClientSecrets`).
  - RFC 8628 Device Authorization Grant (`device.go`), RFC 8693 Token Exchange (`exchange.go`), RFC 9126 Pushed Authorization Requests (`par.go`), RFC 9449 DPoP (`dpop.go`), and RFC 9101 JWT-Secured Authorization Requests (`jar.go`).
- **Storage & Provider Adapters**:
  - Unified Gala storage backends: `storage/db` (Postgres / MySQL / SQLite) and `storage/rdb` (Redis with Lua atomic leases).
  - Provider & host adapters: `contrib/fosite`, `contrib/zitadel`, `contrib/authnly`, `contrib/authzly`, plus `examples/` (host UI, multi-issuer routing) and `scripts/ablation.py` (13/13 security guard ablation cases).
