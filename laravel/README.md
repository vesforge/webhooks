# `github.com/vesforge/webhooks/laravel`

Thin [Laravel Go](https://go.laravel.com) (`v0.7.0+`) adapter sub-module for `github.com/vesforge/webhooks`. Lives in its own `go.mod` so plain Go services never pull `go.laravel.com` dependencies, and framework updates only require releasing a new `laravel/v*` tag.

> **Compatibility:** Tested against `go.laravel.com v0.7.0` (Go `1.27`).

## Installation

```bash
go get github.com/vesforge/webhooks/laravel
```

## Registration (`bootstrap/app.go`)

```go
package bootstrap

import (
	laravel "go.laravel.com"
	webhooks "github.com/vesforge/webhooks/laravel"
)

var Webhooks = webhooks.New(webhooks.Config{
	Schema:      "",           // Optional PostgreSQL schema
	TablePrefix: "",           // Optional table prefix
	BatchSize:   50,
})

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			Webhooks,
		},
	}
}
```

## Usage

### 1. Run Migrations & CLI Commands

`Register` automatically adds the embedded schema migration (`2026_12_27_000001_create_vesforge_webhooks_tables`) and three CLI commands:

```bash
go run . migrate
go run . webhooks:dispatch
go run . webhooks:replay -endpoint ep_123 -enable-endpoint
go run . webhooks:replay -id dlv_456
go run . webhooks:prune -older-than 168h -limit 1000
```

### 2. Transactional Outbound Enqueue

```go
err := db.Transaction(r, func(ctx context.Context) error {
	if err := createOrder(ctx, input); err != nil {
		return err
	}
	_, err := bootstrap.Webhooks.Enqueue(ctx, outbound.EnqueueRequest{
		EventType: "order.paid",
		Payload:   payload,
	})
	return err
})
```

### 3. Inbound Verification Middleware

```go
route.Middleware(webhooks.VerifyWebhook{
	Scheme:           inbound.SchemeStandardWebhooks,
	Secrets:          []string{os.Getenv("WEBHOOK_SECRET")},
	Deduplicate:      true,
	RejectDuplicates: false, // 200 OK short-circuit on duplicate (true returns 409)
}).Post("/webhooks/orders", func(r *web.Request) *web.Response {
	ev, _ := inbound.VerifiedEventFromContext(r.Context())
	_ = ev.Body
	return web.JSON(200, map[string]bool{"ok": true})
})
```

Supported verification schemes: `inbound.SchemeStandardWebhooks` (default; optional `whsec_` prefix, always base64-decoded), `inbound.SchemeStripe` (auto-wires `inbound.StripeJSONIDExtractor` when `Deduplicate: true` and neither `IDHeader` nor `IDExtractor` is set), `inbound.SchemeGitHub`, `inbound.SchemeShopify`, and `inbound.SchemeHMAC` (with `HMACConfig`).

Downstream handlers returning HTTP 5xx or panicking automatically release the deduplication marker so sender retries succeed.

### 4. Direct Store Resolution

```go
store, err := bootstrap.Webhooks.Store(ctx)
```
