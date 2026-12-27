# vesforge/webhooks

Production-grade **Inbound Webhook Verification** and **SSRF-Hardened Outbound Webhook Delivery** for Go and Laravel Go microservices.

- **Zero external dependencies** in the core module (`github.com/vesforge/webhooks`) — Go standard library only.
- **Inbound verification**: Standard Webhooks v1 (`webhook-id`, `webhook-timestamp`, `webhook-signature`, `whsec_*`, multi-secret rotation), Stripe, GitHub, Shopify, and configurable generic HMAC presets with `http.MaxBytesReader` body limits, constant-time `hmac.Equal`, replay tolerance, and post-auth deduplication.
- **SSRF-hardened outbound delivery**: `net.Dialer.Control` inspection on unmapped `netip.Addr` blocking loopback, RFC1918, link-local, cloud metadata (`169.254.169.254`, `fd00:ec2::254`), CGNAT (`100.64.0.0/10`), IPv4-mapped IPv6, and multicast addresses, with redirects disabled (`http.ErrUseLastResponse`) and bounded response reads.
- **Transactional dispatcher & circuit breaker**: `FOR UPDATE SKIP LOCKED` lease claiming, exponential backoff with jitter, dead-letter queue (`dead`) + replay, attempt audit logs, per-endpoint circuit breaker with single-flight half-open probing, and auto-disable thresholds.
- **Embedded SQL migrations**: PostgreSQL and MySQL DDL via `migrations.PostgresFS` and `migrations.MySQLFS`.

## Packages

| Package | Description |
| --- | --- |
| `core` | Domain types, sentinel errors, store interfaces, `DBTX`/`WithTx`, `GenerateID`, `SanitizeUTF8`, and `MemoryStore` |
| `inbound` | Signature verifiers (Standard Webhooks, Stripe, GitHub, Shopify, HMAC), `net/http` middleware, and `Deduplicator` |
| `outbound` | SSRF-hardened `SafeClient`/`SafeTransport`, Standard Webhooks v1 signer, transactional `Enqueue`, and `Dispatcher` |
| `store/postgres` | PostgreSQL `database/sql` store (`FOR UPDATE SKIP LOCKED`, schema/prefix options, `Migrate`) |
| `store/mysql` | MySQL 8+ `database/sql` store (`FOR UPDATE SKIP LOCKED`, `INSERT IGNORE`, prefix option, `Migrate`) |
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

// Inbound verification middleware
verifier, err := inbound.NewStandardWebhooks(
	[]string{"whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"},
	inbound.WithDeduplicator(dedup, inbound.WithDedupSource("stripe"), inbound.WithDedupTTL(24*time.Hour)),
)
handler := verifier.Middleware()(myWebhookHandler)
```

For MySQL 8+, swap in `mysql.New(sqlDB, mysql.WithTablePrefix("billing"))`.

## Roadmap

- **v0.1.0 (Pre-release)**: Core models & `MemoryStore`, inbound verification (`StandardWebhooks`, `Stripe`, `GitHub`, `Shopify`, `HMAC`) with deduplication, SSRF-hardened outbound `Dispatcher` with circuit breaker & DLQ, `store/postgres` & `store/mysql`, embedded migrations, `laravel/` sub-module (`go.laravel.com v0.7.0`), and real Postgres 16 & MySQL 8.4 CI integration suite.

## License

MIT — see [LICENSE](LICENSE).
