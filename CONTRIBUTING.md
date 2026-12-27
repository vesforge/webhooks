# Contributing to `vesforge/webhooks`

Thank you for contributing to `vesforge/webhooks`.

## Module Architecture

- **Root module (`github.com/vesforge/webhooks`)**: Must remain **zero external dependencies** (Go standard library only, `go 1.23+`). Covers `core/`, `inbound/`, `outbound/`, `store/postgres/`, `store/mysql/`, and `migrations/`.
- **Laravel Go sub-module (`laravel/`)**: Independent `go.mod` (`github.com/vesforge/webhooks/laravel`) isolating `go.laravel.com` dependencies.
- **Integration suite (`integration/`)**: Independent `go.mod` (`github.com/vesforge/webhooks/integration`) isolating `pgx/v5` and `go-sql-driver/mysql` test dependencies.

## Local Development

Use a local Go workspace (gitignored) when working across the root module and `laravel/` or `integration/`:

```bash
go work init . ./laravel ./integration
```

Never commit `go.work` or `go.work.sum`.

## Verification

Before opening a pull request, run:

```bash
# Root module
go vet ./...
go test -race -v ./...

# Laravel Go sub-module
cd laravel
GOTOOLCHAIN=auto go vet ./...
GOTOOLCHAIN=auto go test -race -v ./...
```

## Pull Request Checklist

- Keep changes focused and minimal.
- Follow standard `gofmt` formatting and LF line endings (see `.editorconfig` / `.gitattributes`).
- Add or update unit tests for behavioral changes.
- Do not introduce external dependencies into the root `go.mod`.
- Update `CHANGELOG.md` under `## [Unreleased]` for user-facing changes.
- Use Conventional Commit messages (`feat:`, `fix:`, `docs:`, `chore:`, `ci:`).
