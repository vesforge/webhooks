package mysql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"reflect"
	"strings"
	"time"

	"github.com/vesforge/webhooks/core"
	"github.com/vesforge/webhooks/migrations"
)

const maxDeadlockAttempts = 8

// ErrNilDB is returned when New receives a nil *sql.DB.
var ErrNilDB = errors.New("mysql: sql.DB is required")

var _ core.Store = (*Store)(nil)

// Option configures a MySQL Store.
type Option func(*Store)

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

// Store provides MySQL 8+ and MariaDB 10.6+ backed implementations of core.Store
// using database/sql. DSNs must include "?parseTime=true&loc=UTC" so DATETIME(6)
// columns scan directly into UTC time.Time values.
type Store struct {
	db          *sql.DB
	tablePrefix string
	txExtractor core.TxExtractor
}

// New constructs a MySQL Store.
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
	if err := core.ValidateTablePrefix(s.tablePrefix); err != nil {
		return nil, err
	}
	return s, nil
}

// Endpoints returns a *EndpointStore backed by this MySQL store.
func (s *Store) Endpoints() *EndpointStore {
	return &EndpointStore{store: s}
}

// Deliveries returns a *DeliveryStore backed by this MySQL store.
func (s *Store) Deliveries() *DeliveryStore {
	return &DeliveryStore{store: s}
}

// Attempts returns an *AttemptStore backed by this MySQL store.
func (s *Store) Attempts() *AttemptStore {
	return &AttemptStore{store: s}
}

// Inbound returns an *InboundStore backed by this MySQL store.
func (s *Store) Inbound() *InboundStore {
	return &InboundStore{store: s}
}

// Migrate executes the embedded MySQL schema migrations statement-by-statement.
// A session-level GET_LOCK serializes concurrent Migrate calls for the same table prefix.
func (s *Store) Migrate(ctx context.Context) (retErr error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("mysql: acquire migration connection: %w", err)
	}
	defer func() { _ = conn.Close() }()

	lockName := "vesforge_wh_mig_" + s.normalizedPrefix()
	var acquired sql.NullInt64
	if err := conn.QueryRowContext(ctx, "SELECT GET_LOCK(?, 30)", lockName).Scan(&acquired); err != nil {
		return fmt.Errorf("mysql: acquire migration lock %s: %w", lockName, err)
	}
	if !acquired.Valid || acquired.Int64 != 1 {
		return fmt.Errorf("mysql: failed to acquire migration lock %s", lockName)
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		var released sql.NullInt64
		if err := conn.QueryRowContext(unlockCtx, "SELECT RELEASE_LOCK(?)", lockName).Scan(&released); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("mysql: release migration lock %s: %w", lockName, err))
		}
	}()

	entries, err := fs.ReadDir(migrations.MySQLFS, "mysql")
	if err != nil {
		return fmt.Errorf("mysql: read embedded migrations: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		raw, err := fs.ReadFile(migrations.MySQLFS, "mysql/"+entry.Name())
		if err != nil {
			return fmt.Errorf("mysql: read migration %s: %w", entry.Name(), err)
		}
		sqlText := s.rewriteSQL(string(raw))
		for _, stmt := range splitStatements(sqlText) {
			if _, err := conn.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("mysql: apply migration %s: %w", entry.Name(), err)
			}
		}
	}
	return nil
}

// CreateEndpoint delegates to Endpoints().CreateEndpoint.
func (s *Store) CreateEndpoint(ctx context.Context, ep core.Endpoint) error {
	return s.Endpoints().CreateEndpoint(ctx, ep)
}

// GetEndpoint delegates to Endpoints().GetEndpoint.
func (s *Store) GetEndpoint(ctx context.Context, id string) (core.Endpoint, error) {
	return s.Endpoints().GetEndpoint(ctx, id)
}

// UpdateEndpoint delegates to Endpoints().UpdateEndpoint.
func (s *Store) UpdateEndpoint(ctx context.Context, ep core.Endpoint) error {
	return s.Endpoints().UpdateEndpoint(ctx, ep)
}

// RotateEndpointSecret delegates to Endpoints().RotateEndpointSecret.
func (s *Store) RotateEndpointSecret(ctx context.Context, id, newSecret string, previousExpiresAt, now time.Time) (core.Endpoint, error) {
	return s.Endpoints().RotateEndpointSecret(ctx, id, newSecret, previousExpiresAt, now)
}

// DeleteEndpoint delegates to Endpoints().DeleteEndpoint.
func (s *Store) DeleteEndpoint(ctx context.Context, id string) error {
	return s.Endpoints().DeleteEndpoint(ctx, id)
}

// ListEndpointsForEvent delegates to Endpoints().ListEndpointsForEvent.
func (s *Store) ListEndpointsForEvent(ctx context.Context, eventType string) ([]core.Endpoint, error) {
	return s.Endpoints().ListEndpointsForEvent(ctx, eventType)
}

// ListEndpoints delegates to Endpoints().ListEndpoints.
func (s *Store) ListEndpoints(ctx context.Context, filter core.EndpointFilter) ([]core.Endpoint, error) {
	return s.Endpoints().ListEndpoints(ctx, filter)
}

// RecordEndpointSuccess delegates to Endpoints().RecordEndpointSuccess.
func (s *Store) RecordEndpointSuccess(ctx context.Context, id string, now time.Time) error {
	return s.Endpoints().RecordEndpointSuccess(ctx, id, now)
}

// RecordEndpointFailure delegates to Endpoints().RecordEndpointFailure.
func (s *Store) RecordEndpointFailure(ctx context.Context, id string, policy core.FailurePolicy, now time.Time) (core.Endpoint, error) {
	return s.Endpoints().RecordEndpointFailure(ctx, id, policy, now)
}

// TryAcquireHalfOpenProbe delegates to Endpoints().TryAcquireHalfOpenProbe.
func (s *Store) TryAcquireHalfOpenProbe(ctx context.Context, id string, now time.Time, probeLease time.Duration) (bool, error) {
	return s.Endpoints().TryAcquireHalfOpenProbe(ctx, id, now, probeLease)
}

// EnableEndpoint delegates to Endpoints().EnableEndpoint.
func (s *Store) EnableEndpoint(ctx context.Context, id string, now time.Time) error {
	return s.Endpoints().EnableEndpoint(ctx, id, now)
}

// DisableEndpoint delegates to Endpoints().DisableEndpoint.
func (s *Store) DisableEndpoint(ctx context.Context, id, reason string, now time.Time) error {
	return s.Endpoints().DisableEndpoint(ctx, id, reason, now)
}

// InsertDeliveries delegates to Deliveries().InsertDeliveries.
func (s *Store) InsertDeliveries(ctx context.Context, deliveries []core.Delivery) error {
	return s.Deliveries().InsertDeliveries(ctx, deliveries)
}

// ClaimBatch delegates to Deliveries().ClaimBatch.
func (s *Store) ClaimBatch(ctx context.Context, workerID string, limit int, leaseDuration time.Duration, now time.Time) ([]core.Delivery, error) {
	return s.Deliveries().ClaimBatch(ctx, workerID, limit, leaseDuration, now)
}

// MarkDelivered delegates to Deliveries().MarkDelivered.
func (s *Store) MarkDelivered(ctx context.Context, id, workerID string, deliveredAt time.Time) error {
	return s.Deliveries().MarkDelivered(ctx, id, workerID, deliveredAt)
}

// MarkRetry delegates to Deliveries().MarkRetry.
func (s *Store) MarkRetry(ctx context.Context, id, workerID, errMsg string, nextAvailableAt time.Time) error {
	return s.Deliveries().MarkRetry(ctx, id, workerID, errMsg, nextAvailableAt)
}

// RescheduleDeferred delegates to Deliveries().RescheduleDeferred.
func (s *Store) RescheduleDeferred(ctx context.Context, id, workerID, reason string, nextAvailableAt time.Time) error {
	return s.Deliveries().RescheduleDeferred(ctx, id, workerID, reason, nextAvailableAt)
}

// MarkDead delegates to Deliveries().MarkDead.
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

// Replay delegates to Deliveries().Replay.
func (s *Store) Replay(ctx context.Context, deliveryID string, now time.Time) error {
	return s.Deliveries().Replay(ctx, deliveryID, now)
}

// ReplayDeadByEndpoint delegates to Deliveries().ReplayDeadByEndpoint.
func (s *Store) ReplayDeadByEndpoint(ctx context.Context, endpointID string, limit int, now time.Time) (int64, error) {
	return s.Deliveries().ReplayDeadByEndpoint(ctx, endpointID, limit, now)
}

// PruneDeliveries delegates to Deliveries().PruneDeliveries.
func (s *Store) PruneDeliveries(ctx context.Context, deliveredBefore time.Time, limit int) (int64, error) {
	return s.Deliveries().PruneDeliveries(ctx, deliveredBefore, limit)
}

// RecordAttempt delegates to Attempts().RecordAttempt.
func (s *Store) RecordAttempt(ctx context.Context, attempt core.DeliveryAttempt) error {
	return s.Attempts().RecordAttempt(ctx, attempt)
}

// ListAttempts delegates to Attempts().ListAttempts.
func (s *Store) ListAttempts(ctx context.Context, deliveryID string) ([]core.DeliveryAttempt, error) {
	return s.Attempts().ListAttempts(ctx, deliveryID)
}

// RecordIfAbsent delegates to Inbound().RecordIfAbsent.
func (s *Store) RecordIfAbsent(ctx context.Context, source, eventID string, receivedAt, expiresAt time.Time) (bool, error) {
	return s.Inbound().RecordIfAbsent(ctx, source, eventID, receivedAt, expiresAt)
}

// DeleteInbound delegates to Inbound().DeleteInbound.
func (s *Store) DeleteInbound(ctx context.Context, source, eventID string) error {
	return s.Inbound().DeleteInbound(ctx, source, eventID)
}

// PruneInbound delegates to Inbound().PruneInbound.
func (s *Store) PruneInbound(ctx context.Context, expiredBefore time.Time, limit int) (int64, error) {
	return s.Inbound().PruneInbound(ctx, expiredBefore, limit)
}

func (s *Store) txOrNil(ctx context.Context) core.DBTX {
	if s.txExtractor != nil {
		if tx := s.txExtractor(ctx); !core.IsNilDBTX(tx) {
			return tx
		}
	}
	return nil
}

func (s *Store) txOrDB(ctx context.Context) core.DBTX {
	if tx := s.txOrNil(ctx); tx != nil {
		return tx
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

func quoteIdent(ident string) string {
	return "`" + strings.ReplaceAll(ident, "`", "``") + "`"
}

func (s *Store) tableName(base string) string {
	return quoteIdent(s.normalizedPrefix() + base)
}

func (s *Store) rewriteSQL(sqlText string) string {
	prefix := s.normalizedPrefix()
	replacer := strings.NewReplacer(
		"EXISTS webhook_endpoints ", "EXISTS "+s.tableName("webhook_endpoints")+" ",
		"EXISTS webhook_deliveries ", "EXISTS "+s.tableName("webhook_deliveries")+" ",
		"EXISTS webhook_delivery_attempts ", "EXISTS "+s.tableName("webhook_delivery_attempts")+" ",
		"EXISTS webhook_inbound_events ", "EXISTS "+s.tableName("webhook_inbound_events")+" ",
	)
	out := replacer.Replace(sqlText)
	return rewriteQuotedIndexNames(out, prefix)
}

func rewriteQuotedIndexNames(sqlText, prefix string) string {
	const needle = "idx_webhook_"
	var b strings.Builder
	b.Grow(len(sqlText) + 64)
	i := 0
	for i < len(sqlText) {
		pos := strings.Index(sqlText[i:], needle)
		if pos < 0 {
			b.WriteString(sqlText[i:])
			break
		}
		start := i + pos
		b.WriteString(sqlText[i:start])
		end := start
		for end < len(sqlText) {
			ch := sqlText[end]
			isIdent := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_'
			if !isIdent {
				break
			}
			end++
		}
		suffix := strings.TrimPrefix(sqlText[start:end], "idx_")
		b.WriteString(quoteIdent("idx_" + prefix + suffix))
		i = end
	}
	return b.String()
}

// splitStatements splits MySQL/MariaDB SQL text on top-level semicolons while respecting
// line comments (-- and #), block comments (/* */), single/double-quoted strings, and backtick identifiers.
// Comment-only fragments are skipped.
func splitStatements(sqlText string) []string {
	var (
		out     []string
		start   int
		hasCode bool
		n       = len(sqlText)
	)
	flush := func(end int) {
		if !hasCode {
			return
		}
		trimmed := strings.TrimSpace(sqlText[start:end])
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}

	for i := 0; i < n; {
		ch := sqlText[i]
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			i++
			continue
		}
		// Line comment: -- ...\n
		if ch == '-' && i+1 < n && sqlText[i+1] == '-' {
			i += 2
			for i < n && sqlText[i] != '\n' {
				i++
			}
			continue
		}
		// Hash line comment: # ...\n
		if ch == '#' {
			i++
			for i < n && sqlText[i] != '\n' {
				i++
			}
			continue
		}
		// Block comment: /* ... */
		if ch == '/' && i+1 < n && sqlText[i+1] == '*' {
			i += 2
			for i+1 < n && (sqlText[i] != '*' || sqlText[i+1] != '/') {
				i++
			}
			if i+1 < n {
				i += 2
			} else {
				i = n
			}
			continue
		}
		if ch == ';' {
			flush(i)
			i++
			start = i
			hasCode = false
			continue
		}
		hasCode = true
		// Single or double quoted string literal (handles ''/"" and backslash escapes)
		if ch == '\'' || ch == '"' {
			quote := ch
			i++
			for i < n {
				if sqlText[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if sqlText[i] == quote {
					if i+1 < n && sqlText[i+1] == quote {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			continue
		}
		// Backtick identifier (`...` with `` escape)
		if ch == '`' {
			i++
			for i < n {
				if sqlText[i] == '`' {
					if i+1 < n && sqlText[i+1] == '`' {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			continue
		}
		i++
	}
	if start < n {
		flush(n)
	}
	return out
}

func (s *Store) retryDeadlock(ctx context.Context, fn func() error) error {
	for attempt := 0; attempt < maxDeadlockAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := fn()
		if err == nil {
			return nil
		}
		if !isDeadlockError(err) {
			return err
		}
		if attempt == maxDeadlockAttempts-1 {
			return fmt.Errorf("%w: %w", core.ErrDeadlockRetryExhausted, err)
		}
		if waitErr := sleepWithContext(ctx, 2*time.Millisecond*time.Duration(attempt+1)); waitErr != nil {
			return waitErr
		}
	}
	return core.ErrDeadlockRetryExhausted
}

func hasMySQLErrorNumber(err error, target uint16) (matched bool, decided bool) {
	if err == nil {
		return false, false
	}
	if num, ok := extractMySQLErrorNumber(err); ok {
		return num == target, true
	}
	if multi, ok := err.(interface{ Unwrap() []error }); ok {
		for _, sub := range multi.Unwrap() {
			if m, d := hasMySQLErrorNumber(sub, target); d {
				if m {
					return true, true
				}
				decided = true
			}
		}
		return false, decided
	}
	return hasMySQLErrorNumber(errors.Unwrap(err), target)
}

func extractMySQLErrorNumber(err error) (uint16, bool) {
	rv := reflect.ValueOf(err)
	if rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			return 0, false
		}
		rv = rv.Elem()
	}
	if rv.Kind() != reflect.Struct {
		return 0, false
	}
	f := rv.FieldByName("Number")
	if !f.IsValid() {
		return 0, false
	}
	switch f.Kind() {
	case reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uint:
		if v := f.Uint(); v > 0 && v <= 65535 {
			return uint16(v), true
		}
	case reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Int:
		if v := f.Int(); v > 0 && v <= 65535 {
			return uint16(v), true
		}
	}
	return 0, false
}

func isDuplicateKeyError(err error) bool {
	if err == nil {
		return false
	}
	if matched, decided := hasMySQLErrorNumber(err, 1062); decided {
		return matched
	}
	msg := err.Error()
	return strings.Contains(msg, "Error 1062") ||
		strings.Contains(msg, "Duplicate entry")
}

func isDeadlockError(err error) bool {
	if err == nil {
		return false
	}
	if matched, decided := hasMySQLErrorNumber(err, 1213); decided {
		return matched
	}
	msg := err.Error()
	return strings.Contains(msg, "Error 1213") || strings.Contains(msg, "SQLSTATE 40001") || strings.Contains(msg, "Deadlock")
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
