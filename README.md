# vesforge/webhooks

Production-grade **Inbound Webhook Verification** and **SSRF-Hardened Outbound Webhook Delivery** for Go and Laravel Go microservices.

- **Zero external dependencies** in the core module (`github.com/vesforge/webhooks`) — Go standard library only.
- **Inbound verification**: Standard Webhooks v1 (`webhook-id`, `webhook-timestamp`, `webhook-signature`, optional `whsec_` prefix with mandatory base64 secret decoding, multi-secret rotation), Stripe (`StripeJSONIDExtractor` for dedup), GitHub, Shopify, and configurable generic HMAC presets with `http.MaxBytesReader` body limits, constant-time `hmac.Equal`, replay tolerance, and post-auth deduplication with automatic marker release on downstream HTTP 5xx or panic.
- **SSRF-hardened outbound delivery**: Request-time `ValidateTargetURL` (via `SafeClient`'s `RoundTripper` wrapper, enforcing HTTPS-only by default and rejecting non-canonical IPv4, dot-only/double-trailing-dot hosts, whitespace, and control chars) plus `net.Dialer.Control` inspection on unmapped `netip.Addr` blocking loopback, RFC1918, link-local, cloud metadata (`169.254.169.254`, `fd00:ec2::254`), CGNAT (`100.64.0.0/10`), IPv4-mapped IPv6, and reserved/documentation IPv6 ranges (`2001:10::/28`, `2001:20::/28`, `3fff::/20`, `5f00::/16`), with TLS 1.2 minimum, redirects disabled (`CheckRedirect` returns `http.ErrUseLastResponse`), and bounded response reads. Note: callers using `SafeTransport` directly must enforce URL scheme/host checks themselves.
- **Transactional dispatcher & circuit breaker**: `FOR UPDATE SKIP LOCKED` lease claiming (pending first, then expired processing leases), bounded concurrency (`WithConcurrency`), exponential backoff with jitter, dead-letter queue (`dead`) + replay, attempt audit logs, per-endpoint circuit breaker with single-flight half-open probing, and auto-disable thresholds.
- **Embedded SQL migrations**: PostgreSQL and MySQL 8+ / MariaDB 10.6+ DDL via `migrations.PostgresFS` and `migrations.MySQLFS`.

## Packages

| Package | Description |
| --- | --- |
| `core` | Domain types (redacted `Endpoint` JSON/`slog`), sentinel errors, store interfaces, `DBTX`/`WithTx`, `GenerateID`, `SanitizeUTF8`, and `MemoryStore` |
| `inbound` | Signature verifiers (Standard Webhooks, Stripe, GitHub, Shopify, HMAC), `StripeJSONIDExtractor`, `net/http` middleware, and `Deduplicator` |
| `outbound` | SSRF-hardened `SafeClient`/`SafeTransport`, Standard Webhooks v1 signer, transactional `Enqueue`, and `Dispatcher` |
| `store/postgres` | PostgreSQL `database/sql` store (`FOR UPDATE SKIP LOCKED`, quoted identifiers, schema/prefix options, comment-aware `Migrate`) |
| `store/mysql` | MySQL 8+ / MariaDB 10.6+ `database/sql` store (`FOR UPDATE SKIP LOCKED`, atomic `INSERT ... ON DUPLICATE KEY UPDATE` dedup, plain `INSERT` + Error 1062 detection, backtick-quoted identifiers, prefix option, comment-aware `Migrate`) |
| `migrations` | Embedded PostgreSQL and MySQL DDL (`//go:embed`) |
| `laravel` | Thin `go.laravel.com v0.7.0` adapter sub-module (`VerifyWebhook` middleware, `webhooks:dispatch`, `webhooks:replay`, `webhooks:prune`) |
| `integration` | Real PostgreSQL 16 (`pgx/v5`) and MySQL 8.4 (`go-sql-driver/mysql`) integration test suite |

## Quick Start

```bash
go get github.com/vesforge/webhooks
```

```go
pgStore, err := postgres.New(sqlDB, postgres.WithSchema("billing"))
err = pgStore.Migrate(ctx)

dedup, err := inbound.NewStoreDeduplicator(pgStore.Inbound())

// Standard Webhooks v1 (optional whsec_ prefix; secret is always base64-decoded)
verifier, err := inbound.NewStandardWebhooks(
	[]string{"whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"},
	inbound.WithDeduplicator(dedup, inbound.WithDedupTTL(24*time.Hour)),
)
handler := verifier.Middleware()(myWebhookHandler)

// Stripe with deduplication (secret is literal UTF-8; extract event ID from JSON body)
stripeVerifier, err := inbound.NewStripe(
	[]string{"whsec_stripe_literal_secret"},
	inbound.WithIDExtractor(inbound.StripeJSONIDExtractor),
	inbound.WithDeduplicator(dedup, inbound.WithDedupSource("stripe"), inbound.WithDedupTTL(24*time.Hour)),
)
```

For **MySQL 8+** or **MariaDB 10.6+**, swap in `mysql.New(sqlDB, mysql.WithTablePrefix("billing"))`.
MySQL/MariaDB DSNs **must** include `?parseTime=true&loc=UTC` so `DATETIME(6)` columns scan directly into UTC `time.Time` values:

```text
user:pass@tcp(127.0.0.1:3306)/webhooks?parseTime=true&loc=UTC
```

## Roadmap

- **v0.1.0 (Pre-release)**: Core models & `MemoryStore`, inbound verification (`StandardWebhooks`, `Stripe`, `GitHub`, `Shopify`, `HMAC`) with deduplication and 5xx/panic release, SSRF-hardened outbound `Dispatcher` with bounded concurrency, circuit breaker & DLQ, `store/postgres` & `store/mysql`, embedded migrations, `laravel/` sub-module (`go.laravel.com v0.7.0`), and real Postgres 16 & MySQL 8.4 CI integration suite.

## License

MIT — see [LICENSE](LICENSE).
