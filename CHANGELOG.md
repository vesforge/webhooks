# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
