package webhooks

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/db"

	"github.com/vesforge/webhooks/core"
	"github.com/vesforge/webhooks/outbound"
)

const migrationName = "2026_12_27_000001_create_vesforge_webhooks_tables"

// Config configures the Laravel Go webhooks package adapter.
type Config struct {
	// Connection names a configured Laravel Go database connection.
	// Empty uses the application's default connection.
	Connection string

	// Schema optionally places tables inside a dedicated PostgreSQL schema.
	Schema string

	// TablePrefix optionally prefixes all webhook tables and indexes.
	TablePrefix string

	// WorkerID identifies this dispatcher instance when leasing delivery batches.
	WorkerID string

	// BatchSize sets how many deliveries webhooks:dispatch claims per poll cycle.
	BatchSize int

	// PollInterval sets how long webhooks:dispatch waits between polls when idle.
	PollInterval time.Duration

	// LeaseDuration sets how long claimed deliveries remain leased to a worker.
	LeaseDuration time.Duration

	// BaseBackoff sets the initial exponential backoff delay after a failed attempt.
	BaseBackoff time.Duration

	// MaxBackoff caps exponential backoff delays.
	MaxBackoff time.Duration

	// RequestTimeout sets the per-attempt outbound HTTP request timeout.
	RequestTimeout time.Duration

	// MaxResponseBytes caps the response body bytes captured per delivery attempt.
	MaxResponseBytes int64

	// CircuitFailureThreshold opens an endpoint circuit after N consecutive failures.
	// Negative disables circuit opening; zero uses the dispatcher default (5).
	CircuitFailureThreshold int

	// CircuitCooldown sets how long an open circuit waits before permitting a half-open probe.
	CircuitCooldown time.Duration

	// AutoDisableThreshold disables an endpoint after N consecutive failures (0 disables).
	AutoDisableThreshold int

	// AllowHTTP permits plain http:// target URLs (disabled by default; testing/dev only).
	AllowHTTP bool

	// AllowLoopbackForTesting permits loopback delivery targets (testing/dev only).
	AllowLoopbackForTesting bool

	// Concurrency sets the maximum number of concurrent outbound webhook deliveries.
	Concurrency int

	// JitterFraction sets the symmetric retry backoff jitter fraction in [0, 0.5].
	JitterFraction *float64

	// DefaultMaxAttempts sets the default max attempts for deliveries without an explicit value.
	DefaultMaxAttempts int

	// BlockedCIDRs specifies additional CIDR prefixes blocked by outbound SSRF checks.
	BlockedCIDRs []netip.Prefix

	// ErrorHandler optionally receives dispatcher store/processing errors.
	ErrorHandler func(error)

	// Logger optionally logs dispatcher errors and disables the default console error fallback when ErrorHandler is nil.
	Logger *slog.Logger

	// PruneAfter sets the retention age used by webhooks:prune (default: 7 days).
	PruneAfter time.Duration
}

var _ laravel.Package = (*Package)(nil)

// Package integrates vesforge/webhooks with a Laravel Go application.
type Package struct {
	cfg Config
}

// New creates a Laravel Go Package ready to register in laravel.Options.Packages.
func New(cfg Config) *Package {
	return &Package{cfg: cfg}
}

// Register wires embedded schema migrations and webhooks CLI commands into app.
func (p *Package) Register(app *laravel.Registrar) error {
	if p == nil {
		return errors.New("webhooks/laravel: package is nil")
	}
	if app == nil {
		return errors.New("webhooks/laravel: registrar is nil")
	}
	cfg := p.cfg
	if err := core.ValidateSQLIdentifier(cfg.Schema); err != nil {
		return err
	}
	if err := core.ValidateTablePrefix(cfg.TablePrefix); err != nil {
		return err
	}
	app.Migrations(db.Migration{
		Name:          migrationName,
		NoTransaction: true,
		Run: func(ctx context.Context) error {
			return migrateFromContext(ctx, cfg)
		},
	})
	app.Commands(
		&dispatchCommand{cfg: cfg},
		&replayCommand{cfg: cfg},
		&pruneCommand{cfg: cfg},
	)
	return nil
}

// Store returns a dialect-matched core.Store using the database connection or
// active transaction carried by ctx.
func (p *Package) Store(ctx context.Context) (core.Store, error) {
	if p == nil {
		return nil, errors.New("webhooks/laravel: package is nil")
	}
	return StoresFromContext(ctx, p.cfg)
}

// Enqueue resolves matching active endpoints and inserts pending webhook
// deliveries using the database connection or active transaction carried by ctx.
func (p *Package) Enqueue(ctx context.Context, req outbound.EnqueueRequest) ([]string, error) {
	if p == nil {
		return nil, errors.New("webhooks/laravel: package is nil")
	}
	st, err := StoresFromContext(ctx, p.cfg)
	if err != nil {
		return nil, err
	}
	var opts []outbound.EnqueueOption
	if p.cfg.DefaultMaxAttempts > 0 {
		opts = append(opts, outbound.WithDefaultMaxAttempts(p.cfg.DefaultMaxAttempts))
	}
	return outbound.Enqueue(ctx, st, req, opts...)
}
