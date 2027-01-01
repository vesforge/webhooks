# Security Policy

## Supported Versions

| Module | Version | Supported |
| --- | --- | --- |
| `github.com/vesforge/webhooks` | `0.x` (pre-release) | Yes |
| `github.com/vesforge/webhooks/laravel` | `0.x` (pre-release) | Yes |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via one of the following channels:

1. **GitHub Security Advisories** (preferred): Open a private advisory on `vesforge/webhooks`.
2. **Email**: Send details to `vesviet@gmail.com` with the subject `[vesforge/webhooks] Security Report`.

Include a clear description of the issue, affected package/version, and steps to reproduce or a proof of concept when available. We aim to acknowledge reports within **72 hours**.


## Known Limitations

### Replay protection for GitHub and Shopify style HMAC webhooks

GitHub (`X-Hub-Signature-256`) and Shopify (`X-Shopify-Hmac-Sha256`) sign only the raw
request body. Their signatures carry **no timestamp**, so the timestamp tolerance window
(`WithTolerance`) cannot apply: a captured request with a valid signature stays valid
forever and can be replayed by anyone who observes it.

When verifying these providers (`SchemeGitHub`, `SchemeShopify`, or body-only `SchemeHMAC` without `TimestampHeader`):

- Always enable deduplication. `SchemeGitHub` and `SchemeShopify` automatically extract the
  provider's delivery ID header (`X-GitHub-Delivery`, `X-Shopify-Webhook-Id`); for generic
  `SchemeHMAC`, configure `IDHeader`/`WithIDHeader` or `WithIDExtractor`. Replays are rejected
  only while the marker is retained, so choose a `DedupTTL` that covers your acceptable replay
  window; replays after the marker is pruned will be accepted.
- Make downstream handlers idempotent, and where the provider offers it, check the event's own
  timestamp or payload fields.
- Serve the endpoint over HTTPS only so signed requests cannot be captured in transit.

Providers that sign a timestamp together with the body (Standard Webhooks, Stripe) are
protected by the tolerance window in addition to deduplication.
