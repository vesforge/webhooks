package mysql

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/vesforge/webhooks/core"
)

var _ core.DeliveryStore = (*DeliveryStore)(nil)

// DeliveryStore implements core.DeliveryStore for MySQL 8+.
type DeliveryStore struct {
	store *Store
}

// Enqueue persists a single delivery using an active transaction from ctx when present.
func (d *DeliveryStore) Enqueue(ctx context.Context, del core.Delivery) error {
	return d.InsertDeliveries(ctx, []core.Delivery{del})
}

// InsertDeliveries persists one or more deliveries using an active transaction from ctx when present.
func (d *DeliveryStore) InsertDeliveries(ctx context.Context, deliveries []core.Delivery) error {
	if len(deliveries) == 0 {
		return nil
	}

	placeholders := make([]string, len(deliveries))
	args := make([]any, 0, len(deliveries)*14)
	for i, del := range deliveries {
		id := del.ID
		if id == "" {
			id = core.GenerateID(del.CreatedAt)
		}
		status := del.Status
		if status == "" {
			status = core.DeliveryPending
		}
		maxAttempts := del.MaxAttempts
		if maxAttempts <= 0 {
			maxAttempts = 5
		}
		createdAt := del.CreatedAt
		if createdAt.IsZero() {
			createdAt = time.Now().UTC()
		} else {
			createdAt = createdAt.UTC()
		}
		availableAt := del.AvailableAt
		if availableAt.IsZero() {
			availableAt = createdAt
		} else {
			availableAt = availableAt.UTC()
		}
		headersJSON, err := marshalStringMap(del.Headers)
		if err != nil {
			return fmt.Errorf("mysql: marshal delivery headers: %w", err)
		}

		placeholders[i] = "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
		args = append(args,
			id,
			del.EndpointID,
			del.EventType,
			del.Payload,
			headersJSON,
			string(status),
			del.Attempts,
			maxAttempts,
			availableAt,
			nullableTime(del.LockedUntil),
			del.LockedBy,
			core.SanitizeUTF8(del.LastError, 4096),
			createdAt,
			nullableTime(del.DeliveredAt),
		)
	}

	query := fmt.Sprintf(`
		INSERT INTO %s (
			id, endpoint_id, event_type, payload, headers,
			status, attempts, max_attempts, available_at,
			locked_until, locked_by, last_error, created_at, delivered_at
		) VALUES %s
	`, d.store.tableName("webhook_deliveries"), strings.Join(placeholders, ", "))

	if _, err := d.store.txOrDB(ctx).ExecContext(ctx, query, args...); err != nil {
		return fmt.Errorf("mysql: insert deliveries: %w", err)
	}
	return nil
}

// ClaimBatch atomically claims up to limit ready deliveries inside a transaction using FOR UPDATE SKIP LOCKED.
func (d *DeliveryStore) ClaimBatch(ctx context.Context, workerID string, limit int, leaseDuration time.Duration, now time.Time) ([]core.Delivery, error) {
	if limit <= 0 {
		return nil, nil
	}

	tx, err := d.store.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("mysql: begin claim tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	nowUTC := now.UTC()
	leaseEnd := nowUTC.Add(leaseDuration)
	table := d.store.tableName("webhook_deliveries")

	selectQuery := fmt.Sprintf(`
		SELECT id, endpoint_id, event_type, payload, headers,
		       status, attempts, max_attempts, available_at,
		       locked_until, locked_by, last_error, created_at, delivered_at
		FROM %s
		WHERE (status = 'pending' AND available_at <= ?)
		   OR (status = 'processing' AND locked_until <= ?)
		ORDER BY available_at ASC, id ASC
		LIMIT ?
		FOR UPDATE SKIP LOCKED
	`, table)

	rows, err := tx.QueryContext(ctx, selectQuery, nowUTC, nowUTC, limit)
	if err != nil {
		return nil, fmt.Errorf("mysql: select claim batch: %w", err)
	}

	var deliveries []core.Delivery
	for rows.Next() {
		del, err := scanDelivery(rows)
		if err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("mysql: scan delivery: %w", err)
		}
		deliveries = append(deliveries, del)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, fmt.Errorf("mysql: iterate claimed deliveries: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("mysql: close claim rows: %w", err)
	}

	if len(deliveries) == 0 {
		if err := tx.Commit(); err != nil {
			return nil, fmt.Errorf("mysql: commit empty claim tx: %w", err)
		}
		return nil, nil
	}

	placeholders := make([]string, len(deliveries))
	args := make([]any, 0, len(deliveries)+2)
	args = append(args, workerID, leaseEnd)
	for i := range deliveries {
		placeholders[i] = "?"
		args = append(args, deliveries[i].ID)
		deliveries[i].Status = core.DeliveryProcessing
		deliveries[i].Attempts++
		deliveries[i].LockedBy = workerID
		until := leaseEnd
		deliveries[i].LockedUntil = &until
	}

	updateQuery := fmt.Sprintf(`
		UPDATE %s
		SET status = 'processing',
		    attempts = attempts + 1,
		    locked_by = ?,
		    locked_until = ?
		WHERE id IN (%s)
	`, table, strings.Join(placeholders, ", "))

	if _, err := tx.ExecContext(ctx, updateQuery, args...); err != nil {
		return nil, fmt.Errorf("mysql: mark batch processing: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("mysql: commit claim tx: %w", err)
	}
	return deliveries, nil
}

// MarkDelivered transitions a leased delivery to core.DeliveryDelivered.
func (d *DeliveryStore) MarkDelivered(ctx context.Context, id, workerID string, deliveredAt time.Time) error {
	query := fmt.Sprintf(`
		UPDATE %s
		SET status = 'delivered',
		    locked_by = '',
		    locked_until = NULL,
		    last_error = '',
		    delivered_at = ?
		WHERE id = ? AND locked_by = ?
	`, d.store.tableName("webhook_deliveries"))

	if _, err := d.store.db.ExecContext(ctx, query, deliveredAt.UTC(), id, workerID); err != nil {
		return fmt.Errorf("mysql: mark delivered: %w", err)
	}
	return nil
}

// MarkRetry releases a leased delivery back to pending with a future AvailableAt.
func (d *DeliveryStore) MarkRetry(ctx context.Context, id, workerID, errMsg string, nextAvailableAt time.Time) error {
	query := fmt.Sprintf(`
		UPDATE %s
		SET status = 'pending',
		    locked_by = '',
		    locked_until = NULL,
		    last_error = ?,
		    available_at = ?
		WHERE id = ? AND locked_by = ?
	`, d.store.tableName("webhook_deliveries"))

	if _, err := d.store.db.ExecContext(ctx, query, core.SanitizeUTF8(errMsg, 4096), nextAvailableAt.UTC(), id, workerID); err != nil {
		return fmt.Errorf("mysql: mark retry: %w", err)
	}
	return nil
}

// RescheduleDeferred returns a leased delivery to pending without consuming an attempt.
func (d *DeliveryStore) RescheduleDeferred(ctx context.Context, id, workerID, reason string, nextAvailableAt time.Time) error {
	query := fmt.Sprintf(`
		UPDATE %s
		SET status = 'pending',
		    locked_by = '',
		    locked_until = NULL,
		    last_error = ?,
		    available_at = ?,
		    attempts = CASE WHEN attempts > 0 THEN attempts - 1 ELSE 0 END
		WHERE id = ? AND locked_by = ?
	`, d.store.tableName("webhook_deliveries"))

	if _, err := d.store.db.ExecContext(ctx, query, core.SanitizeUTF8(reason, 4096), nextAvailableAt.UTC(), id, workerID); err != nil {
		return fmt.Errorf("mysql: reschedule deferred: %w", err)
	}
	return nil
}

// MarkDead transitions a leased delivery to core.DeliveryDead.
func (d *DeliveryStore) MarkDead(ctx context.Context, id, workerID, errMsg string) error {
	query := fmt.Sprintf(`
		UPDATE %s
		SET status = 'dead',
		    locked_by = '',
		    locked_until = NULL,
		    last_error = ?
		WHERE id = ? AND locked_by = ?
	`, d.store.tableName("webhook_deliveries"))

	if _, err := d.store.db.ExecContext(ctx, query, core.SanitizeUTF8(errMsg, 4096), id, workerID); err != nil {
		return fmt.Errorf("mysql: mark dead: %w", err)
	}
	return nil
}

// GetDelivery returns a delivery by ID or core.ErrDeliveryNotFound.
func (d *DeliveryStore) GetDelivery(ctx context.Context, id string) (core.Delivery, error) {
	query := fmt.Sprintf(`
		SELECT id, endpoint_id, event_type, payload, headers,
		       status, attempts, max_attempts, available_at,
		       locked_until, locked_by, last_error, created_at, delivered_at
		FROM %s
		WHERE id = ?
	`, d.store.tableName("webhook_deliveries"))

	del, err := scanDelivery(d.store.txOrDB(ctx).QueryRowContext(ctx, query, id))
	if errors.Is(err, sql.ErrNoRows) {
		return core.Delivery{}, core.ErrDeliveryNotFound
	}
	if err != nil {
		return core.Delivery{}, fmt.Errorf("mysql: get delivery: %w", err)
	}
	return del, nil
}

// ListDeliveries returns deliveries matching filter ordered by created_at ASC, id ASC.
func (d *DeliveryStore) ListDeliveries(ctx context.Context, filter core.DeliveryFilter) ([]core.Delivery, error) {
	var (
		clauses []string
		args    []any
	)
	if filter.EndpointID != "" {
		clauses = append(clauses, "endpoint_id = ?")
		args = append(args, filter.EndpointID)
	}
	if filter.EventType != "" {
		clauses = append(clauses, "event_type = ?")
		args = append(args, filter.EventType)
	}
	if filter.Status != "" {
		clauses = append(clauses, "status = ?")
		args = append(args, string(filter.Status))
	}

	var b strings.Builder
	fmt.Fprintf(&b, `
		SELECT id, endpoint_id, event_type, payload, headers,
		       status, attempts, max_attempts, available_at,
		       locked_until, locked_by, last_error, created_at, delivered_at
		FROM %s
	`, d.store.tableName("webhook_deliveries"))
	if len(clauses) > 0 {
		b.WriteString(" WHERE ")
		b.WriteString(strings.Join(clauses, " AND "))
	}
	b.WriteString(" ORDER BY created_at ASC, id ASC")
	if filter.Limit > 0 {
		b.WriteString(" LIMIT ?")
		args = append(args, filter.Limit)
		if filter.Offset > 0 {
			b.WriteString(" OFFSET ?")
			args = append(args, filter.Offset)
		}
	}

	rows, err := d.store.txOrDB(ctx).QueryContext(ctx, b.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("mysql: list deliveries: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var matched []core.Delivery
	for rows.Next() {
		del, err := scanDelivery(rows)
		if err != nil {
			return nil, fmt.Errorf("mysql: scan delivery: %w", err)
		}
		matched = append(matched, del)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("mysql: iterate deliveries: %w", err)
	}

	if filter.Limit <= 0 && filter.Offset > 0 {
		if filter.Offset >= len(matched) {
			return nil, nil
		}
		matched = matched[filter.Offset:]
	}
	return matched, nil
}

// Replay resets a dead delivery back to pending, returning core.ErrDeliveryNotFound if missing or not dead.
func (d *DeliveryStore) Replay(ctx context.Context, deliveryID string, now time.Time) error {
	query := fmt.Sprintf(`
		UPDATE %s
		SET status = 'pending',
		    attempts = 0,
		    available_at = ?,
		    locked_by = '',
		    locked_until = NULL,
		    last_error = '',
		    delivered_at = NULL
		WHERE id = ? AND status = 'dead'
	`, d.store.tableName("webhook_deliveries"))

	res, err := d.store.db.ExecContext(ctx, query, now.UTC(), deliveryID)
	if err != nil {
		return fmt.Errorf("mysql: replay delivery: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("mysql: replay delivery rows affected: %w", err)
	}
	if affected == 0 {
		return core.ErrDeliveryNotFound
	}
	return nil
}

// ReplayDeadByEndpoint resets up to limit dead deliveries (for endpointID, or all endpoints when empty) to pending.
func (d *DeliveryStore) ReplayDeadByEndpoint(ctx context.Context, endpointID string, limit int, now time.Time) (int64, error) {
	if limit <= 0 {
		limit = 100
	}
	table := d.store.tableName("webhook_deliveries")
	nowUTC := now.UTC()

	var (
		res sql.Result
		err error
	)
	if endpointID != "" {
		query := fmt.Sprintf(`
			UPDATE %s
			SET status = 'pending',
			    attempts = 0,
			    available_at = ?,
			    locked_by = '',
			    locked_until = NULL,
			    last_error = '',
			    delivered_at = NULL
			WHERE endpoint_id = ? AND status = 'dead'
			ORDER BY created_at ASC, id ASC
			LIMIT ?
		`, table)
		res, err = d.store.db.ExecContext(ctx, query, nowUTC, endpointID, limit)
	} else {
		query := fmt.Sprintf(`
			UPDATE %s
			SET status = 'pending',
			    attempts = 0,
			    available_at = ?,
			    locked_by = '',
			    locked_until = NULL,
			    last_error = '',
			    delivered_at = NULL
			WHERE status = 'dead'
			ORDER BY created_at ASC, id ASC
			LIMIT ?
		`, table)
		res, err = d.store.db.ExecContext(ctx, query, nowUTC, limit)
	}
	if err != nil {
		return 0, fmt.Errorf("mysql: replay dead deliveries: %w", err)
	}
	return res.RowsAffected()
}

// PruneDeliveries deletes up to limit delivered deliveries older than deliveredBefore and their attempts.
func (d *DeliveryStore) PruneDeliveries(ctx context.Context, deliveredBefore time.Time, limit int) (int64, error) {
	if limit <= 0 {
		limit = 1000
	}

	deliveriesTable := d.store.tableName("webhook_deliveries")
	attemptsTable := d.store.tableName("webhook_delivery_attempts")

	selectQuery := fmt.Sprintf(`
		SELECT id
		FROM %s
		WHERE status = 'delivered' AND delivered_at < ?
		ORDER BY delivered_at ASC, id ASC
		LIMIT ?
	`, deliveriesTable)

	rows, err := d.store.db.QueryContext(ctx, selectQuery, deliveredBefore.UTC(), limit)
	if err != nil {
		return 0, fmt.Errorf("mysql: select deliveries to prune: %w", err)
	}

	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return 0, fmt.Errorf("mysql: scan delivery id to prune: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, fmt.Errorf("mysql: iterate delivery ids to prune: %w", err)
	}
	if err := rows.Close(); err != nil {
		return 0, fmt.Errorf("mysql: close prune id rows: %w", err)
	}

	if len(ids) == 0 {
		return 0, nil
	}

	placeholders := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		placeholders[i] = "?"
		args[i] = id
	}
	inClause := strings.Join(placeholders, ", ")

	deleteAttemptsQuery := fmt.Sprintf(`DELETE FROM %s WHERE delivery_id IN (%s)`, attemptsTable, inClause)
	if _, err := d.store.db.ExecContext(ctx, deleteAttemptsQuery, args...); err != nil {
		return 0, fmt.Errorf("mysql: prune delivery attempts: %w", err)
	}

	deleteDeliveriesQuery := fmt.Sprintf(`DELETE FROM %s WHERE id IN (%s)`, deliveriesTable, inClause)
	res, err := d.store.db.ExecContext(ctx, deleteDeliveriesQuery, args...)
	if err != nil {
		return 0, fmt.Errorf("mysql: prune deliveries: %w", err)
	}
	return res.RowsAffected()
}

func scanDelivery(s rowScanner) (core.Delivery, error) {
	var (
		del         core.Delivery
		headersRaw  []byte
		status      string
		availableAt time.Time
		lockedUntil sql.NullTime
		createdAt   time.Time
		deliveredAt sql.NullTime
	)

	err := s.Scan(
		&del.ID,
		&del.EndpointID,
		&del.EventType,
		&del.Payload,
		&headersRaw,
		&status,
		&del.Attempts,
		&del.MaxAttempts,
		&availableAt,
		&lockedUntil,
		&del.LockedBy,
		&del.LastError,
		&createdAt,
		&deliveredAt,
	)
	if err != nil {
		return core.Delivery{}, err
	}

	del.Status = core.DeliveryStatus(status)
	del.AvailableAt = availableAt.UTC()
	del.CreatedAt = createdAt.UTC()

	if len(headersRaw) > 0 && string(headersRaw) != "null" {
		if err := json.Unmarshal(headersRaw, &del.Headers); err != nil {
			return core.Delivery{}, fmt.Errorf("unmarshal headers: %w", err)
		}
	}
	if lockedUntil.Valid {
		t := lockedUntil.Time.UTC()
		del.LockedUntil = &t
	}
	if deliveredAt.Valid {
		t := deliveredAt.Time.UTC()
		del.DeliveredAt = &t
	}
	return del, nil
}
