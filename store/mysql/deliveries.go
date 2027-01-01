package mysql

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/vesforge/webhooks/core"
)

var _ core.DeliveryStore = (*DeliveryStore)(nil)

const batchChunkSize = 500

// DeliveryStore implements core.DeliveryStore for MySQL 8+ and MariaDB 10.6+.
type DeliveryStore struct {
	store *Store
}

// InsertDeliveries persists one or more deliveries using an active transaction from ctx when present,
// chunking inserts at 500 rows per statement.
func (d *DeliveryStore) InsertDeliveries(ctx context.Context, deliveries []core.Delivery) error {
	if len(deliveries) == 0 {
		return nil
	}

	for _, del := range deliveries {
		if err := core.ValidateDelivery(del); err != nil {
			return err
		}
	}

	table := d.store.tableName("webhook_deliveries")
	exec := d.store.txOrDB(ctx)
	var ownedTx *sql.Tx
	if len(deliveries) > batchChunkSize && d.store.txOrNil(ctx) == nil {
		var err error
		ownedTx, err = d.store.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("mysql: begin insert deliveries tx: %w", err)
		}
		defer func() { _ = ownedTx.Rollback() }()
		exec = ownedTx
	}
	nowFallback := time.Now().UTC().Truncate(time.Microsecond)

	for start := 0; start < len(deliveries); start += batchChunkSize {
		end := min(start+batchChunkSize, len(deliveries))
		chunk := deliveries[start:end]

		placeholders := make([]string, len(chunk))
		args := make([]any, 0, len(chunk)*14)
		for i, del := range chunk {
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
				createdAt = nowFallback
			} else {
				createdAt = createdAt.UTC().Truncate(time.Microsecond)
			}
			availableAt := del.AvailableAt
			if availableAt.IsZero() {
				availableAt = createdAt
			} else {
				availableAt = availableAt.UTC().Truncate(time.Microsecond)
			}
			headersJSON, err := marshalStringMap(del.Headers)
			if err != nil {
				return fmt.Errorf("mysql: marshal delivery headers: %w", err)
			}

			payload := del.Payload
			if payload == nil {
				payload = []byte{}
			}
			placeholders[i] = "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
			args = append(args,
				id,
				del.EndpointID,
				del.EventType,
				payload,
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
		`, table, strings.Join(placeholders, ", "))

		if _, err := exec.ExecContext(ctx, query, args...); err != nil {
			return fmt.Errorf("mysql: insert deliveries: %w", err)
		}
	}
	if ownedTx != nil {
		if err := ownedTx.Commit(); err != nil {
			return fmt.Errorf("mysql: commit insert deliveries tx: %w", err)
		}
	}
	return nil
}

// ClaimBatch atomically claims up to limit ready deliveries inside a transaction using FOR UPDATE SKIP LOCKED
// with bounded deadlock retries. Ready pending deliveries are claimed first, then expired processing leases.
func (d *DeliveryStore) ClaimBatch(ctx context.Context, workerID string, limit int, leaseDuration time.Duration, now time.Time) ([]core.Delivery, error) {
	if err := core.ValidateWorkerID(workerID); err != nil {
		return nil, err
	}
	if leaseDuration <= 0 {
		return nil, core.ErrInvalidLeaseDuration
	}
	if limit <= 0 {
		return nil, nil
	}

	nowUTC := now.UTC().Truncate(time.Microsecond)
	leaseEnd := now.UTC().Add(leaseDuration).Truncate(time.Microsecond)
	table := d.store.tableName("webhook_deliveries")

	pendingQuery := fmt.Sprintf(`
		SELECT id, endpoint_id, event_type, payload, headers,
		       status, attempts, max_attempts, available_at,
		       locked_until, locked_by, last_error, created_at, delivered_at
		FROM %s
		WHERE status = 'pending' AND available_at <= ?
		ORDER BY available_at ASC, id ASC
		LIMIT ?
		FOR UPDATE SKIP LOCKED
	`, table)

	expiredQuery := fmt.Sprintf(`
		SELECT id, endpoint_id, event_type, payload, headers,
		       status, attempts, max_attempts, available_at,
		       locked_until, locked_by, last_error, created_at, delivered_at
		FROM %s
		WHERE status = 'processing' AND locked_until <= ?
		ORDER BY locked_until ASC, id ASC
		LIMIT ?
		FOR UPDATE SKIP LOCKED
	`, table)

	var claimed []core.Delivery
	err := d.store.retryDeadlock(ctx, func() error {
		// Use READ COMMITTED to disable InnoDB gap locks on secondary-index
		// FOR UPDATE SKIP LOCKED scans and prevent Error 1213 deadlocks.
		tx, err := d.store.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
		if err != nil {
			return fmt.Errorf("mysql: begin claim tx: %w", err)
		}
		defer func() { _ = tx.Rollback() }()

		deliveries, err := queryDeliveries(ctx, tx, pendingQuery, nowUTC, limit)
		if err != nil {
			return fmt.Errorf("mysql: select pending claim batch: %w", err)
		}
		if len(deliveries) < limit {
			expired, err := queryDeliveries(ctx, tx, expiredQuery, nowUTC, limit-len(deliveries))
			if err != nil {
				return fmt.Errorf("mysql: select expired claim batch: %w", err)
			}
			deliveries = append(deliveries, expired...)
		}

		if len(deliveries) == 0 {
			if err := tx.Commit(); err != nil {
				return fmt.Errorf("mysql: commit empty claim tx: %w", err)
			}
			claimed = nil
			return nil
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
			return fmt.Errorf("mysql: mark batch processing: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("mysql: commit claim tx: %w", err)
		}
		claimed = deliveries
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(claimed, func(a, b core.Delivery) int {
		if c := a.AvailableAt.Compare(b.AvailableAt); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return claimed, nil
}

func queryDeliveries(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]core.Delivery, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var deliveries []core.Delivery
	for rows.Next() {
		del, err := scanDelivery(rows)
		if err != nil {
			return nil, fmt.Errorf("mysql: scan delivery: %w", err)
		}
		deliveries = append(deliveries, del)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("mysql: iterate claimed deliveries: %w", err)
	}
	return deliveries, nil
}

// MarkDelivered transitions a leased delivery to core.DeliveryDelivered.
func (d *DeliveryStore) MarkDelivered(ctx context.Context, id, workerID string, deliveredAt time.Time) error {
	if workerID == "" {
		return core.ErrEmptyWorkerID
	}
	query := fmt.Sprintf(`
		UPDATE %s
		SET status = 'delivered',
		    locked_by = '',
		    locked_until = NULL,
		    last_error = '',
		    delivered_at = ?
		WHERE id = ? AND status = 'processing' AND locked_by = ?
	`, d.store.tableName("webhook_deliveries"))

	if _, err := d.store.db.ExecContext(ctx, query, deliveredAt.UTC().Truncate(time.Microsecond), id, workerID); err != nil {
		return fmt.Errorf("mysql: mark delivered: %w", err)
	}
	return nil
}

// MarkRetry releases a leased delivery back to pending with a future AvailableAt.
func (d *DeliveryStore) MarkRetry(ctx context.Context, id, workerID, errMsg string, nextAvailableAt time.Time) error {
	if workerID == "" {
		return core.ErrEmptyWorkerID
	}
	query := fmt.Sprintf(`
		UPDATE %s
		SET status = 'pending',
		    locked_by = '',
		    locked_until = NULL,
		    last_error = ?,
		    available_at = ?
		WHERE id = ? AND status = 'processing' AND locked_by = ?
	`, d.store.tableName("webhook_deliveries"))

	if _, err := d.store.db.ExecContext(ctx, query, core.SanitizeUTF8(errMsg, 4096), nextAvailableAt.UTC().Truncate(time.Microsecond), id, workerID); err != nil {
		return fmt.Errorf("mysql: mark retry: %w", err)
	}
	return nil
}

// RescheduleDeferred returns a leased delivery to pending without consuming an attempt.
func (d *DeliveryStore) RescheduleDeferred(ctx context.Context, id, workerID, reason string, nextAvailableAt time.Time) error {
	if workerID == "" {
		return core.ErrEmptyWorkerID
	}
	query := fmt.Sprintf(`
		UPDATE %s
		SET status = 'pending',
		    locked_by = '',
		    locked_until = NULL,
		    last_error = ?,
		    available_at = ?,
		    attempts = CASE WHEN attempts > 0 THEN attempts - 1 ELSE 0 END
		WHERE id = ? AND status = 'processing' AND locked_by = ?
	`, d.store.tableName("webhook_deliveries"))

	if _, err := d.store.db.ExecContext(ctx, query, core.SanitizeUTF8(reason, 4096), nextAvailableAt.UTC().Truncate(time.Microsecond), id, workerID); err != nil {
		return fmt.Errorf("mysql: reschedule deferred: %w", err)
	}
	return nil
}

// MarkDead transitions a leased delivery to core.DeliveryDead.
func (d *DeliveryStore) MarkDead(ctx context.Context, id, workerID, errMsg string) error {
	if workerID == "" {
		return core.ErrEmptyWorkerID
	}
	query := fmt.Sprintf(`
		UPDATE %s
		SET status = 'dead',
		    locked_by = '',
		    locked_until = NULL,
		    last_error = ?
		WHERE id = ? AND status = 'processing' AND locked_by = ?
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
// Limit <= 0 defaults to core.DefaultListDeliveriesLimit; larger values are capped at core.MaxListDeliveriesLimit.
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
	b.WriteString(" LIMIT ?")
	args = append(args, core.ClampDeliveryLimit(filter.Limit))
	if filter.Offset > 0 {
		b.WriteString(" OFFSET ?")
		args = append(args, filter.Offset)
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

	res, err := d.store.txOrDB(ctx).ExecContext(ctx, query, now.UTC().Truncate(time.Microsecond), deliveryID)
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
// When limit <= 0, all matching dead deliveries are replayed.
func (d *DeliveryStore) ReplayDeadByEndpoint(ctx context.Context, endpointID string, limit int, now time.Time) (int64, error) {
	table := d.store.tableName("webhook_deliveries")
	nowUTC := now.UTC().Truncate(time.Microsecond)

	clauses := []string{"status = 'dead'"}
	selArgs := []any{}
	if endpointID != "" {
		clauses = append(clauses, "endpoint_id = ?")
		selArgs = append(selArgs, endpointID)
	}
	limitClause := ""
	if limit > 0 {
		limitClause = "LIMIT ?"
		selArgs = append(selArgs, limit)
	}
	selectQuery := fmt.Sprintf(`
		SELECT id
		FROM %s
		WHERE %s
		ORDER BY created_at ASC, id ASC
		%s
		FOR UPDATE SKIP LOCKED
	`, table, strings.Join(clauses, " AND "), limitClause)

	run := func(q core.DBTX) (int64, error) {
		rows, err := q.QueryContext(ctx, selectQuery, selArgs...)
		if err != nil {
			return 0, fmt.Errorf("mysql: select dead deliveries to replay: %w", err)
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return 0, fmt.Errorf("mysql: scan dead delivery id: %w", err)
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return 0, fmt.Errorf("mysql: iterate dead delivery ids: %w", err)
		}
		if err := rows.Close(); err != nil {
			return 0, fmt.Errorf("mysql: close dead delivery id rows: %w", err)
		}

		var total int64
		for start := 0; start < len(ids); start += batchChunkSize {
			chunk := ids[start:min(start+batchChunkSize, len(ids))]
			placeholders := make([]string, len(chunk))
			args := make([]any, 0, len(chunk)+1)
			args = append(args, nowUTC)
			for i, id := range chunk {
				placeholders[i] = "?"
				args = append(args, id)
			}
			updateQuery := fmt.Sprintf(`
				UPDATE %s
				SET status = 'pending',
				    attempts = 0,
				    available_at = ?,
				    locked_by = '',
				    locked_until = NULL,
				    last_error = '',
				    delivered_at = NULL
				WHERE id IN (%s) AND status = 'dead'
			`, table, strings.Join(placeholders, ", "))
			res, err := q.ExecContext(ctx, updateQuery, args...)
			if err != nil {
				return 0, fmt.Errorf("mysql: replay dead deliveries: %w", err)
			}
			affected, err := res.RowsAffected()
			if err != nil {
				return 0, fmt.Errorf("mysql: replay dead deliveries rows affected: %w", err)
			}
			total += affected
		}
		return total, nil
	}

	// A caller-provided transaction owns isolation level and deadlock handling.
	if tx := d.store.txOrNil(ctx); tx != nil {
		return run(tx)
	}

	var replayed int64
	err := d.store.retryDeadlock(ctx, func() error {
		tx, err := d.store.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
		if err != nil {
			return fmt.Errorf("mysql: begin replay dead tx: %w", err)
		}
		defer func() { _ = tx.Rollback() }()
		n, err := run(tx)
		if err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("mysql: commit replay dead tx: %w", err)
		}
		replayed = n
		return nil
	})
	if err != nil {
		return 0, err
	}
	return replayed, nil
}

// PruneDeliveries deletes up to limit delivered deliveries older than deliveredBefore and their attempts
// inside a single transaction, chunking deletes at 500 rows per statement.
func (d *DeliveryStore) PruneDeliveries(ctx context.Context, deliveredBefore time.Time, limit int) (int64, error) {
	if limit <= 0 {
		limit = 1000
	}

	deliveriesTable := d.store.tableName("webhook_deliveries")
	attemptsTable := d.store.tableName("webhook_delivery_attempts")

	var totalDeleted int64
	err := d.store.retryDeadlock(ctx, func() error {
		totalDeleted = 0
		tx, err := d.store.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
		if err != nil {
			return fmt.Errorf("mysql: begin prune deliveries tx: %w", err)
		}
		defer func() { _ = tx.Rollback() }()

		selectQuery := fmt.Sprintf(`
			SELECT id
			FROM %s
			WHERE status = 'delivered' AND delivered_at < ?
			ORDER BY delivered_at ASC, id ASC
			LIMIT ?
			FOR UPDATE SKIP LOCKED
		`, deliveriesTable)

		rows, err := tx.QueryContext(ctx, selectQuery, deliveredBefore.UTC().Truncate(time.Microsecond), limit)
		if err != nil {
			return fmt.Errorf("mysql: select deliveries to prune: %w", err)
		}

		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return fmt.Errorf("mysql: scan delivery id to prune: %w", err)
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("mysql: iterate delivery ids to prune: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("mysql: close prune id rows: %w", err)
		}

		if len(ids) == 0 {
			if err := tx.Commit(); err != nil {
				return fmt.Errorf("mysql: commit empty prune tx: %w", err)
			}
			return nil
		}

		for start := 0; start < len(ids); start += batchChunkSize {
			end := min(start+batchChunkSize, len(ids))
			chunk := ids[start:end]

			placeholders := make([]string, len(chunk))
			args := make([]any, len(chunk))
			for i, id := range chunk {
				placeholders[i] = "?"
				args[i] = id
			}
			inClause := strings.Join(placeholders, ", ")

			deleteAttemptsQuery := fmt.Sprintf(`DELETE FROM %s WHERE delivery_id IN (%s)`, attemptsTable, inClause)
			if _, err := tx.ExecContext(ctx, deleteAttemptsQuery, args...); err != nil {
				return fmt.Errorf("mysql: prune delivery attempts: %w", err)
			}

			deleteDeliveriesQuery := fmt.Sprintf(`DELETE FROM %s WHERE id IN (%s)`, deliveriesTable, inClause)
			res, err := tx.ExecContext(ctx, deleteDeliveriesQuery, args...)
			if err != nil {
				return fmt.Errorf("mysql: prune deliveries: %w", err)
			}
			affected, err := res.RowsAffected()
			if err != nil {
				return fmt.Errorf("mysql: prune deliveries rows affected: %w", err)
			}
			totalDeleted += affected
		}

		if err := tx.Commit(); err != nil {
			return fmt.Errorf("mysql: commit prune deliveries tx: %w", err)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return totalDeleted, nil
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
