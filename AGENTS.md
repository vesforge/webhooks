# AGENTS.md — Integrating `github.com/vesforge/webhooks`

## Module Layout

- `github.com/vesforge/webhooks/core` — pure Go domain types, sentinel errors, store interfaces, `DBTX`/`WithTx` transaction helpers, ID/UTF-8 helpers, and thread-safe `MemoryStore` (stdlib only).
- `github.com/vesforge/webhooks/inbound` — Standard Webhooks v1, Stripe, GitHub, Shopify, and generic HMAC verifiers, `net/http` middleware, and post-auth `Deduplicator`.
- `github.com/vesforge/webhooks/outbound` — SSRF-hardened `http.Client`/`http.Transport`, Standard Webhooks v1 signer, transactional `Enqueue`, and `Dispatcher` with leases, backoff+jitter, circuit breaker, and DLQ.
- `github.com/vesforge/webhooks/store/postgres` — PostgreSQL `database/sql` store (`FOR UPDATE SKIP LOCKED`, `WithSchema`, `WithTablePrefix`, `WithTxExtractor`, `Migrate`).
- `github.com/vesforge/webhooks/store/mysql` — MySQL 8+ `database/sql` store (`FOR UPDATE SKIP LOCKED`, atomic `INSERT ... ON DUPLICATE KEY UPDATE` dedup, plain `INSERT` + Error 1062 detection, `WithTablePrefix`, `WithTxExtractor`, `Migrate`).
- `github.com/vesforge/webhooks/migrations` — embedded SQL migrations (`PostgresFS`, `MySQLFS`).
- `github.com/vesforge/webhooks/laravel` — thin adapter sub-module for `go.laravel.com v0.7.0` (`package webhooks`).
- `github.com/vesforge/webhooks/integration` — real PostgreSQL and MySQL integration test suite (`POSTGRES_DSN`, `MYSQL_DSN`).

## Integration Rules

1. **Always verify signatures and timestamps before deduplicating** — `inbound.Verifier` executes all cryptographic and replay checks before touching `Deduplicator`.
2. **Always base64-decode Standard Webhooks v1 secrets** — strip an optional `whsec_` prefix and base64-decode for Standard Webhooks v1; Stripe, GitHub, Shopify, and generic HMAC use literal UTF-8 secret bytes.
3. **Use `outbound.SafeClient` in production** — keep `AllowHTTP` and `AllowLoopbackForTesting` disabled outside local development/tests, and do not re-enable HTTP redirects on outbound delivery clients.
4. **MySQL/MariaDB DSN requirement** — include `?parseTime=true&loc=UTC` (supported: MySQL 8+ and MariaDB 10.6+).
5. **Pass caller transaction contexts (`core.WithTx`) to `outbound.Enqueue`** so webhook deliveries commit or roll back atomically with domain state.
6. **Run migrations** from `migrations.PostgresFS` or `migrations.MySQLFS` before creating endpoints, enqueueing deliveries, or starting `Dispatcher.Run(ctx)`.

## Verification Commands

```bash
go vet ./...
go test -race -v ./...
```
