# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- `core`: Enforced SQL identifier length limits (`schema <= 63`, `tablePrefix <= 20`), redacted `Endpoint.Secret` and `Endpoint.PreviousSecret` from JSON and `slog` output, completed `EndpointStore` (`UpdateEndpoint`, `RotateEndpointSecret`, `DeleteEndpoint`, `ListEndpoints`), `DeliveryStore` (`GetDelivery`, `ListDeliveries`), and `InboundStore` (`DeleteInbound`), simplified `RecordEndpointFailure` to take `FailurePolicy`, and aligned `MemoryStore.ListAttempts` to `created_at ASC, attempt_number ASC, id ASC`.
- `inbound` & `outbound`: Enforced official Standard Webhooks v1 base64 secret decoding (with optional `whsec_` prefix), added `StripeJSONIDExtractor` and fail-fast dedup configuration validation, released inbound deduplication markers on downstream HTTP 5xx or panic, replaced O(N) `MemoryDeduplicator` eviction with a bounded min-heap, returned bare `http.ErrUseLastResponse` from `CheckRedirect`, added missing IANA IPv6 SSRF ranges (`2001:10::/28`, `2001:20::/28`, `3fff::/20`, `5f00::/16`), enforced TLS 1.2 minimum, added bounded concurrency (`WithConcurrency`) and detached post-HTTP write contexts to `Dispatcher`, and removed duplicate exported aliases.
- `migrations`, `store/postgres`, & `store/mysql`: Updated composite indexes on `webhook_deliveries` and `webhook_delivery_attempts`, quoted all interpolated SQL identifiers, added comment/string-literal-aware SQL statement splitters, split `ClaimBatch` (pending first, then expired leases), guarded worker transitions with `status = 'processing'` and non-empty `workerID`, and hardened MySQL queries with `JSON_CONTAINS`, chunked inserts/prunes, transactional pruning, deadlock retry on `ClaimBatch`, and narrowed deadlock detection.
- `laravel`: Added `ErrDatabaseUnavailable` and pool-scoped `(*db.DB).Within(ctx)` transaction extraction, early identifier validation in `Register`, `IDHeader`/`IDExtractor` with Stripe auto-wiring and redacted 500 errors in `VerifyWebhook`, batch-looping `-limit`/`-older-than` flags in `webhooks:prune`, and strict flag validation in `webhooks:replay`.
- CI: Added top-level `permissions: contents: read`, disabled setup-go cache on the zero-dep root module, and added `golangci-lint` and `govulncheck` to `test-integration`.

### Added
- `core`: Zero-dependency domain contracts (`Endpoint`, `Delivery`, `DeliveryAttempt`, `InboundEvent`, `EndpointFilter`, `DeliveryFilter`, `FailurePolicy`, `FailureTransition`), sentinel errors, store interfaces, `DBTX`/`WithTx` context helpers, `GenerateID`, `SanitizeUTF8`, and thread-safe `MemoryStore`.
- `inbound`: Standard Webhooks v1 (`whsec_*`, multi-secret rotation), Stripe, GitHub, Shopify, and configurable HMAC verifiers, `http.MaxBytesReader` body limits, constant-time signature checks, replay tolerance, `net/http` middleware, and post-auth `Deduplicator` (`MemoryDeduplicator`, `StoreDeduplicator`).
- `outbound`: SSRF-hardened `SafeClient`/`SafeTransport` (`net.Dialer.Control` on unmapped `netip.Addr`, disabled redirects, bounded responses), Standard Webhooks v1 signer, transactional `Enqueue`, and `Dispatcher` with lease claiming, exponential backoff + jitter, circuit breaker, auto-disable, DLQ, replay, and pruning.
- `migrations`: Embedded PostgreSQL and MySQL DDL (`PostgresFS`, `MySQLFS`) covering `webhook_endpoints`, `webhook_deliveries`, `webhook_delivery_attempts`, and `webhook_inbound_events`.
- `store/postgres`: PostgreSQL `database/sql` store with `FOR UPDATE SKIP LOCKED`, atomic circuit-breaker transitions, `WithSchema`, `WithTablePrefix`, `WithTxExtractor`, and `Migrate`.
- `store/mysql`: MySQL 8+ `database/sql` store with `FOR UPDATE SKIP LOCKED`, `INSERT IGNORE` + expired TTL reclaim, deadlock retry handling, `WithTablePrefix`, `WithTxExtractor`, and statement-split `Migrate`.
- `laravel`: Independent `github.com/vesforge/webhooks/laravel` sub-module targeting `go.laravel.com v0.7.0` with `laravel.Package` registration, embedded `db.Migration`, `db.From(ctx)` transaction bridge, `VerifyWebhook` middleware, and `webhooks:dispatch` / `webhooks:replay` / `webhooks:prune` CLI commands.
- `integration`: Real PostgreSQL 16 (`pgx/v5`) and MySQL 8.4 (`go-sql-driver/mysql`) integration test suite covering transaction rollback/commit, 5-worker `FOR UPDATE SKIP LOCKED` concurrency, circuit-breaker recovery & DLQ replay, concurrent inbound deduplication, and pruning.
- Repository hygiene and CI gates: `.gitattributes`, `.editorconfig`, `.golangci.yml`, `CONTRIBUTING.md`, `SECURITY.md`, `golangci-lint`, `govulncheck`, weekly `go.laravel.com@latest` compatibility workflow, Postgres/MySQL service containers in CI, and Dependabot configuration.
