package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"github.com/vesforge/webhooks/core"
	"github.com/vesforge/webhooks/migrations"
)

// ErrNilDB is returned when New receives a nil *sql.DB.
var ErrNilDB = errors.New("postgres: sql.DB is required")

var _ core.Store = (*Store)(nil)

// Option configures a PostgreSQL Store.
type Option func(*Store)

// WithSchema places webhook tables inside the given PostgreSQL schema.
func WithSchema(schema string) Option {
	return func(s *Store) {
		s.schema = schema
	}
}

// WithTablePrefix prepends a prefix to all table and index names.
// A trailing underscore is added automatically when omitted.
func WithTablePrefix(prefix string) Option {
	return func(s *Store) {
		s.tablePrefix = prefix
	}
}

// WithTxExtractor overrides how active transactions are extracted from context.Context.
// By default, transactions attached via core.WithTx are used.
func WithTxExtractor(fn core.TxExtractor) Option {
	return func(s *Store) {
		if fn != nil {
			s.txExtractor = fn
		}
	}
}

// Store provides PostgreSQL-backed implementations of core.Store and its sub-stores
// using database/sql.
type Store struct {
	db          *sql.DB
	schema      string
	tablePrefix string
	txExtractor core.TxExtractor
}

// New constructs a PostgreSQL Store.
func New(db *sql.DB, opts ...Option) (*Store, error) {
	if db == nil {
		return nil, ErrNilDB
	}
	s := &Store{
		db: db,
		txExtractor: func(ctx context.Context) core.DBTX {
			if tx, ok := core.TxFromContext(ctx); ok {
				return tx
			}
			return nil
		},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	if err := core.ValidateSQLIdentifier(s.schema); err != nil {
		return nil, err
	}
	if err := core.ValidateSQLIdentifier(s.tablePrefix); err != nil {
		return nil, err
	}
	return s, nil
}

// Endpoints returns a core.EndpointStore backed by this PostgreSQL store.
func (s *Store) Endpoints() *EndpointStore {
	return &EndpointStore{store: s}
}

// Deliveries returns a core.DeliveryStore backed by this PostgreSQL store.
func (s *Store) Deliveries() *DeliveryStore {
	return &DeliveryStore{store: s}
}

// Attempts returns a core.AttemptStore backed by this PostgreSQL store.
func (s *Store) Attempts() *AttemptStore {
	return &AttemptStore{store: s}
}

// Inbound returns a core.InboundStore backed by this PostgreSQL store.
func (s *Store) Inbound() *InboundStore {
	return &InboundStore{store: s}
}

// CreateEndpoint implements core.EndpointStore.
func (s *Store) CreateEndpoint(ctx context.Context, ep core.Endpoint) error {
	return s.Endpoints().CreateEndpoint(ctx, ep)
}

// GetEndpoint implements core.EndpointStore.
func (s *Store) GetEndpoint(ctx context.Context, id string) (core.Endpoint, error) {
	return s.Endpoints().GetEndpoint(ctx, id)
}

// ListEndpointsForEvent implements core.EndpointStore.
func (s *Store) ListEndpointsForEvent(ctx context.Context, eventType string) ([]core.Endpoint, error) {
	return s.Endpoints().ListEndpointsForEvent(ctx, eventType)
}

// ListEndpoints delegates to Endpoints().ListEndpoints.
func (s *Store) ListEndpoints(ctx context.Context, filter core.EndpointFilter) ([]core.Endpoint, error) {
	return s.Endpoints().ListEndpoints(ctx, filter)
}

// RecordEndpointSuccess implements core.EndpointStore.
func (s *Store) RecordEndpointSuccess(ctx context.Context, id string, now time.Time) error {
	return s.Endpoints().RecordEndpointSuccess(ctx, id, now)
}

// RecordEndpointFailure implements core.EndpointStore.
func (s *Store) RecordEndpointFailure(ctx context.Context, id string, failureThreshold int, cooldown time.Duration, autoDisableThreshold int, reason string, now time.Time) (core.Endpoint, error) {
	return s.Endpoints().RecordEndpointFailure(ctx, id, failureThreshold, cooldown, autoDisableThreshold, reason, now)
}

// TryAcquireHalfOpenProbe implements core.EndpointStore.
func (s *Store) TryAcquireHalfOpenProbe(ctx context.Context, id string, now time.Time, probeLease time.Duration) (bool, error) {
	return s.Endpoints().TryAcquireHalfOpenProbe(ctx, id, now, probeLease)
}

// EnableEndpoint implements core.EndpointStore.
func (s *Store) EnableEndpoint(ctx context.Context, id string, now time.Time) error {
	return s.Endpoints().EnableEndpoint(ctx, id, now)
}

// DisableEndpoint implements core.EndpointStore.
func (s *Store) DisableEndpoint(ctx context.Context, id, reason string, now time.Time) error {
	return s.Endpoints().DisableEndpoint(ctx, id, reason, now)
}

// InsertDeliveries implements core.DeliveryStore.
func (s *Store) InsertDeliveries(ctx context.Context, deliveries []core.Delivery) error {
	return s.Deliveries().InsertDeliveries(ctx, deliveries)
}

// ClaimBatch implements core.DeliveryStore.
func (s *Store) ClaimBatch(ctx context.Context, workerID string, limit int, leaseDuration time.Duration, now time.Time) ([]core.Delivery, error) {
	return s.Deliveries().ClaimBatch(ctx, workerID, limit, leaseDuration, now)
}

// MarkDelivered implements core.DeliveryStore.
func (s *Store) MarkDelivered(ctx context.Context, id, workerID string, deliveredAt time.Time) error {
	return s.Deliveries().MarkDelivered(ctx, id, workerID, deliveredAt)
}

// MarkRetry implements core.DeliveryStore.
func (s *Store) MarkRetry(ctx context.Context, id, workerID, errMsg string, nextAvailableAt time.Time) error {
	return s.Deliveries().MarkRetry(ctx, id, workerID, errMsg, nextAvailableAt)
}

// RescheduleDeferred implements core.DeliveryStore.
func (s *Store) RescheduleDeferred(ctx context.Context, id, workerID, reason string, nextAvailableAt time.Time) error {
	return s.Deliveries().RescheduleDeferred(ctx, id, workerID, reason, nextAvailableAt)
}

// MarkDead implements core.DeliveryStore.
func (s *Store) MarkDead(ctx context.Context, id, workerID, errMsg string) error {
	return s.Deliveries().MarkDead(ctx, id, workerID, errMsg)
}

// GetDelivery delegates to Deliveries().GetDelivery.
func (s *Store) GetDelivery(ctx context.Context, id string) (core.Delivery, error) {
	return s.Deliveries().GetDelivery(ctx, id)
}

// ListDeliveries delegates to Deliveries().ListDeliveries.
func (s *Store) ListDeliveries(ctx context.Context, filter core.DeliveryFilter) ([]core.Delivery, error) {
	return s.Deliveries().ListDeliveries(ctx, filter)
}

// Replay implements core.DeliveryStore.
func (s *Store) Replay(ctx context.Context, deliveryID string, now time.Time) error {
	return s.Deliveries().Replay(ctx, deliveryID, now)
}

// ReplayDeadByEndpoint implements core.DeliveryStore.
func (s *Store) ReplayDeadByEndpoint(ctx context.Context, endpointID string, limit int, now time.Time) (int64, error) {
	return s.Deliveries().ReplayDeadByEndpoint(ctx, endpointID, limit, now)
}

// PruneDeliveries implements core.DeliveryStore.
func (s *Store) PruneDeliveries(ctx context.Context, deliveredBefore time.Time, limit int) (int64, error) {
	return s.Deliveries().PruneDeliveries(ctx, deliveredBefore, limit)
}

// RecordAttempt implements core.AttemptStore.
func (s *Store) RecordAttempt(ctx context.Context, attempt core.DeliveryAttempt) error {
	return s.Attempts().RecordAttempt(ctx, attempt)
}

// ListAttempts implements core.AttemptStore.
func (s *Store) ListAttempts(ctx context.Context, deliveryID string) ([]core.DeliveryAttempt, error) {
	return s.Attempts().ListAttempts(ctx, deliveryID)
}

// RecordIfAbsent implements core.InboundStore.
func (s *Store) RecordIfAbsent(ctx context.Context, source, eventID string, receivedAt, expiresAt time.Time) (bool, error) {
	return s.Inbound().RecordIfAbsent(ctx, source, eventID, receivedAt, expiresAt)
}

// PruneInbound implements core.InboundStore.
func (s *Store) PruneInbound(ctx context.Context, expiredBefore time.Time, limit int) (int64, error) {
	return s.Inbound().PruneInbound(ctx, expiredBefore, limit)
}

// Migrate executes the embedded PostgreSQL schema migrations.
func (s *Store) Migrate(ctx context.Context) error {
	if s.schema != "" {
		if _, err := s.db.ExecContext(ctx, fmt.Sprintf("CREATE SCHEMA IF NOT EXISTS %s", s.schema)); err != nil {
			return fmt.Errorf("postgres: create schema %s: %w", s.schema, err)
		}
	}

	entries, err := fs.ReadDir(migrations.PostgresFS, "postgres")
	if err != nil {
		return fmt.Errorf("postgres: read embedded migrations: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		raw, err := fs.ReadFile(migrations.PostgresFS, "postgres/"+entry.Name())
		if err != nil {
			return fmt.Errorf("postgres: read migration %s: %w", entry.Name(), err)
		}
		stmt := s.rewriteSQL(string(raw))
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("postgres: apply migration %s: %w", entry.Name(), err)
		}
	}
	return nil
}

func (s *Store) txOrDB(ctx context.Context) core.DBTX {
	if s.txExtractor != nil {
		if tx := s.txExtractor(ctx); tx != nil {
			return tx
		}
	}
	return s.db
}

func (s *Store) normalizedPrefix() string {
	if s.tablePrefix == "" {
		return ""
	}
	if strings.HasSuffix(s.tablePrefix, "_") {
		return s.tablePrefix
	}
	return s.tablePrefix + "_"
}

func (s *Store) tableName(base string) string {
	name := s.normalizedPrefix() + base
	if s.schema != "" {
		return s.schema + "." + name
	}
	return name
}

func (s *Store) rewriteSQL(sqlText string) string {
	prefix := s.normalizedPrefix()
	if s.schema == "" && prefix == "" {
		return sqlText
	}

	replacer := strings.NewReplacer(
		"ON webhook_endpoints ", "ON "+s.tableName("webhook_endpoints")+" ",
		"ON webhook_deliveries ", "ON "+s.tableName("webhook_deliveries")+" ",
		"ON webhook_delivery_attempts ", "ON "+s.tableName("webhook_delivery_attempts")+" ",
		"ON webhook_inbound_events ", "ON "+s.tableName("webhook_inbound_events")+" ",
		"EXISTS webhook_endpoints ", "EXISTS "+s.tableName("webhook_endpoints")+" ",
		"EXISTS webhook_deliveries ", "EXISTS "+s.tableName("webhook_deliveries")+" ",
		"EXISTS webhook_delivery_attempts ", "EXISTS "+s.tableName("webhook_delivery_attempts")+" ",
		"EXISTS webhook_inbound_events ", "EXISTS "+s.tableName("webhook_inbound_events")+" ",
		"idx_webhook_endpoints_", prefix+"idx_webhook_endpoints_",
		"idx_webhook_deliveries_", prefix+"idx_webhook_deliveries_",
		"idx_webhook_delivery_attempts_", prefix+"idx_webhook_delivery_attempts_",
		"idx_webhook_inbound_events_", prefix+"idx_webhook_inbound_events_",
	)
	return replacer.Replace(sqlText)
}
