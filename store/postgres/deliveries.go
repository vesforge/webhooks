package postgres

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

const insertBatchSize = 500

// DeliveryStore implements core.DeliveryStore for PostgreSQL.
type DeliveryStore struct {
	store *Store
}

// InsertDeliveries persists one or more webhook deliveries using an active transaction from ctx when present.
func (d *DeliveryStore) InsertDeliveries(ctx context.Context, deliveries []core.Delivery) error {
	if len(deliveries) == 0 {
		return nil
	}

	table := d.store.tableName("webhook_deliveries")
	exec := d.store.txOrDB(ctx)
	var ownedTx *sql.Tx
	if len(deliveries) > insertBatchSize && exec == d.store.db {
		var err error
		ownedTx, err = d.store.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("postgres: begin insert deliveries tx: %w", err)
		}
		defer func() { _ = ownedTx.Rollback() }()
		exec = ownedTx
	}
	nowFallback := time.Now().UTC()

	for start := 0; start < len(deliveries); start += insertBatchSize {
		end := min(start+insertBatchSize, len(deliveries))
		chunk := deliveries[start:end]

		var (
			valuePlaceholders = make([]string, 0, len(chunk))
			args              = make([]any, 0, len(chunk)*14)
		)
		for idx, del := range chunk {
			createdAt := del.CreatedAt.UTC()
			if del.CreatedAt.IsZero() {
				createdAt = nowFallback
			}
			availableAt := del.AvailableAt.UTC()
			if del.AvailableAt.IsZero() {
				availableAt = createdAt
			}
			id := del.ID
			if id == "" {
				id = core.GenerateID(createdAt)
			}
			status := del.Status
			if status == "" {
				status = core.DeliveryPending
			}
			maxAttempts := del.MaxAttempts
			if maxAttempts <= 0 {
				maxAttempts = 5
			}
			headersJSON, err := marshalStringMap(del.Headers)
			if err != nil {
				return fmt.Errorf("postgres: marshal delivery headers: %w", err)
			}
			var lockedUntil any
			if del.LockedUntil != nil {
				lockedUntil = del.LockedUntil.UTC()
			}
			var deliveredAt any
			if del.DeliveredAt != nil {
				deliveredAt = del.DeliveredAt.UTC()
			}

			base := idx * 14
			valuePlaceholders = append(valuePlaceholders, fmt.Sprintf(
				"($%d, $%d, $%d, $%d, $%d::jsonb, $%d, $%d, $%d, $%d, $%d, $%d, $%d, $%d, $%d)",
				base+1, base+2, base+3, base+4, base+5, base+6, base+7,
				base+8, base+9, base+10, base+11, base+12, base+13, base+14,
			))
			payload := del.Payload
			if payload == nil {
				payload = []byte{}
			}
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
				lockedUntil,
				del.LockedBy,
				core.SanitizeUTF8(del.LastError, 4096),
				createdAt,
				deliveredAt,
			)
		}

		query := fmt.Sprintf(`
			INSERT INTO %s (
				id, endpoint_id, event_type, payload, headers,
				status, attempts, max_attempts, available_at,
				locked_until, locked_by, last_error, created_at, delivered_at
			) VALUES %s
		`, table, strings.Join(valuePlaceholders, ", "))

		if _, err := exec.ExecContext(ctx, query, args...); err != nil {
			return fmt.Errorf("postgres: insert deliveries: %w", err)
		}
	}
	if ownedTx != nil {
		if err := ownedTx.Commit(); err != nil {
			return fmt.Errorf("postgres: commit insert deliveries tx: %w", err)
		}
	}
	return nil
}

// ClaimBatch atomically claims up to limit ready deliveries using FOR UPDATE SKIP LOCKED.
// Ready pending deliveries are claimed first; remaining capacity is filled with expired processing leases.
func (d *DeliveryStore) ClaimBatch(ctx context.Context, workerID string, limit int, leaseDuration time.Duration, now time.Time) ([]core.Delivery, error) {
	if workerID == "" {
		return nil, core.ErrEmptyWorkerID
	}
	if limit <= 0 {
		return nil, nil
	}

	nowUTC := now.UTC()
	leaseEnd := nowUTC.Add(leaseDuration)
	table := d.store.tableName("webhook_deliveries")

	pendingQuery := fmt.Sprintf(`
		WITH next_batch AS (
			SELECT id
			FROM %s
			WHERE status = 'pending' AND available_at <= $1
			ORDER BY available_at ASC, id ASC
			LIMIT $2
			FOR UPDATE SKIP LOCKED
		)
		UPDATE %s AS d
		SET status = 'processing',
		    attempts = d.attempts + 1,
		    locked_by = $3,
		    locked_until = $4
		FROM next_batch
		WHERE d.id = next_batch.id
		RETURNING d.id, d.endpoint_id, d.event_type, d.payload, d.headers,
		          d.status, d.attempts, d.max_attempts, d.available_at,
		          d.locked_until, d.locked_by, d.last_error, d.created_at, d.delivered_at
	`, table, table)

	deliveries, err := d.claimQuery(ctx, pendingQuery, nowUTC, limit, workerID, leaseEnd)
	if err != nil {
		return nil, err
	}
	if len(deliveries) < limit {
		expiredQuery := fmt.Sprintf(`
			WITH next_batch AS (
				SELECT id
				FROM %s
				WHERE status = 'processing' AND locked_until <= $1
				ORDER BY locked_until ASC, id ASC
				LIMIT $2
				FOR UPDATE SKIP LOCKED
			)
			UPDATE %s AS d
			SET status = 'processing',
			    attempts = d.attempts + 1,
			    locked_by = $3,
			    locked_until = $4
			FROM next_batch
			WHERE d.id = next_batch.id
			RETURNING d.id, d.endpoint_id, d.event_type, d.payload, d.headers,
			          d.status, d.attempts, d.max_attempts, d.available_at,
			          d.locked_until, d.locked_by, d.last_error, d.created_at, d.delivered_at
		`, table, table)

		expired, err := d.claimQuery(ctx, expiredQuery, nowUTC, limit-len(deliveries), workerID, leaseEnd)
		if err != nil {
			return nil, err
		}
		deliveries = append(deliveries, expired...)
	}
	slices.SortFunc(deliveries, func(a, b core.Delivery) int {
		if c := a.AvailableAt.Compare(b.AvailableAt); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return deliveries, nil
}

func (d *DeliveryStore) claimQuery(ctx context.Context, query string, nowUTC time.Time, limit int, workerID string, leaseEnd time.Time) ([]core.Delivery, error) {
	rows, err := d.store.db.QueryContext(ctx, query, nowUTC, limit, workerID, leaseEnd)
	if err != nil {
		return nil, fmt.Errorf("postgres: claim batch: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var deliveries []core.Delivery
	for rows.Next() {
		del, scanErr := scanDeliveryRow(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("postgres: scan claimed delivery: %w", scanErr)
		}
		deliveries = append(deliveries, del)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: iterate claimed deliveries: %w", err)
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
		    delivered_at = $1
		WHERE id = $2 AND status = 'processing' AND locked_by = $3
	`, d.store.tableName("webhook_deliveries"))

	if _, err := d.store.db.ExecContext(ctx, query, deliveredAt.UTC(), id, workerID); err != nil {
		return fmt.Errorf("postgres: mark delivered: %w", err)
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
		    last_error = $1,
		    available_at = $2
		WHERE id = $3 AND status = 'processing' AND locked_by = $4
	`, d.store.tableName("webhook_deliveries"))

	safeErr := core.SanitizeUTF8(errMsg, 4096)
	if _, err := d.store.db.ExecContext(ctx, query, safeErr, nextAvailableAt.UTC(), id, workerID); err != nil {
		return fmt.Errorf("postgres: mark retry: %w", err)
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
		    last_error = $1,
		    available_at = $2,
		    attempts = GREATEST(attempts - 1, 0)
		WHERE id = $3 AND status = 'processing' AND locked_by = $4
	`, d.store.tableName("webhook_deliveries"))

	safeReason := core.SanitizeUTF8(reason, 4096)
	if _, err := d.store.db.ExecContext(ctx, query, safeReason, nextAvailableAt.UTC(), id, workerID); err != nil {
		return fmt.Errorf("postgres: reschedule deferred: %w", err)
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
		    last_error = $1
		WHERE id = $2 AND status = 'processing' AND locked_by = $3
	`, d.store.tableName("webhook_deliveries"))

	safeErr := core.SanitizeUTF8(errMsg, 4096)
	if _, err := d.store.db.ExecContext(ctx, query, safeErr, id, workerID); err != nil {
		return fmt.Errorf("postgres: mark dead: %w", err)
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
		WHERE id = $1
	`, d.store.tableName("webhook_deliveries"))

	row := d.store.txOrDB(ctx).QueryRowContext(ctx, query, id)
	del, err := scanDeliveryRow(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return core.Delivery{}, core.ErrDeliveryNotFound
		}
		return core.Delivery{}, fmt.Errorf("postgres: get delivery: %w", err)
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
		args = append(args, filter.EndpointID)
		clauses = append(clauses, fmt.Sprintf("endpoint_id = $%d", len(args)))
	}
	if filter.EventType != "" {
		args = append(args, filter.EventType)
		clauses = append(clauses, fmt.Sprintf("event_type = $%d", len(args)))
	}
	if filter.Status != "" {
		args = append(args, string(filter.Status))
		clauses = append(clauses, fmt.Sprintf("status = $%d", len(args)))
	}

	whereClause := ""
	if len(clauses) > 0 {
		whereClause = "WHERE " + strings.Join(clauses, " AND ")
	}
	limitClause := ""
	if filter.Limit > 0 {
		args = append(args, filter.Limit)
		limitClause = fmt.Sprintf("LIMIT $%d", len(args))
	}
	offsetClause := ""
	if filter.Offset > 0 {
		args = append(args, filter.Offset)
		offsetClause = fmt.Sprintf("OFFSET $%d", len(args))
	}

	query := fmt.Sprintf(`
		SELECT id, endpoint_id, event_type, payload, headers,
		       status, attempts, max_attempts, available_at,
		       locked_until, locked_by, last_error, created_at, delivered_at
		FROM %s
		%s
		ORDER BY created_at ASC, id ASC
		%s %s
	`, d.store.tableName("webhook_deliveries"), whereClause, limitClause, offsetClause)

	rows, err := d.store.txOrDB(ctx).QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("postgres: list deliveries: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var deliveries []core.Delivery
	for rows.Next() {
		del, scanErr := scanDeliveryRow(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("postgres: scan delivery: %w", scanErr)
		}
		deliveries = append(deliveries, del)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: iterate deliveries: %w", err)
	}
	return deliveries, nil
}

// Replay resets a dead delivery back to pending, returning core.ErrDeliveryNotFound
// if the delivery does not exist or is not in dead status.
func (d *DeliveryStore) Replay(ctx context.Context, deliveryID string, now time.Time) error {
	query := fmt.Sprintf(`
		UPDATE %s
		SET status = 'pending',
		    attempts = 0,
		    available_at = $2,
		    locked_by = '',
		    locked_until = NULL,
		    last_error = '',
		    delivered_at = NULL
		WHERE id = $1 AND status = 'dead'
	`, d.store.tableName("webhook_deliveries"))

	res, err := d.store.txOrDB(ctx).ExecContext(ctx, query, deliveryID, now.UTC())
	if err != nil {
		return fmt.Errorf("postgres: replay delivery: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("postgres: replay rows affected: %w", err)
	}
	if affected == 0 {
		return core.ErrDeliveryNotFound
	}
	return nil
}

// ReplayDeadByEndpoint resets up to limit dead deliveries (for endpointID, or all endpoints when empty)
// back to pending, returning the number of replayed rows.
func (d *DeliveryStore) ReplayDeadByEndpoint(ctx context.Context, endpointID string, limit int, now time.Time) (int64, error) {
	table := d.store.tableName("webhook_deliveries")
	args := []any{now.UTC()}

	endpointClause := ""
	if endpointID != "" {
		args = append(args, endpointID)
		endpointClause = fmt.Sprintf("AND endpoint_id = $%d", len(args))
	}
	limitClause := ""
	if limit > 0 {
		args = append(args, limit)
		limitClause = fmt.Sprintf("LIMIT $%d", len(args))
	}

	query := fmt.Sprintf(`
		WITH target AS (
			SELECT id
			FROM %s
			WHERE status = 'dead' %s
			ORDER BY created_at ASC, id ASC
			%s
			FOR UPDATE SKIP LOCKED
		)
		UPDATE %s AS d
		SET status = 'pending',
		    attempts = 0,
		    available_at = $1,
		    locked_by = '',
		    locked_until = NULL,
		    last_error = '',
		    delivered_at = NULL
		FROM target
		WHERE d.id = target.id
	`, table, endpointClause, limitClause, table)

	res, err := d.store.txOrDB(ctx).ExecContext(ctx, query, args...)
	if err != nil {
		return 0, fmt.Errorf("postgres: replay dead by endpoint: %w", err)
	}
	return res.RowsAffected()
}

// PruneDeliveries atomically deletes up to limit delivered deliveries older than deliveredBefore
// along with their recorded delivery attempts.
func (d *DeliveryStore) PruneDeliveries(ctx context.Context, deliveredBefore time.Time, limit int) (int64, error) {
	if limit <= 0 {
		limit = 1000
	}
	deliveriesTable := d.store.tableName("webhook_deliveries")
	attemptsTable := d.store.tableName("webhook_delivery_attempts")

	query := fmt.Sprintf(`
		WITH doomed AS (
			SELECT id
			FROM %s
			WHERE status = 'delivered' AND delivered_at < $1
			LIMIT $2
			FOR UPDATE SKIP LOCKED
		),
		deleted_attempts AS (
			DELETE FROM %s AS a
			USING doomed
			WHERE a.delivery_id = doomed.id
		)
		DELETE FROM %s AS d
		USING doomed
		WHERE d.id = doomed.id
		  AND d.status = 'delivered'
		  AND d.delivered_at < $1
	`, deliveriesTable, attemptsTable, deliveriesTable)

	res, err := d.store.db.ExecContext(ctx, query, deliveredBefore.UTC(), limit)
	if err != nil {
		return 0, fmt.Errorf("postgres: prune deliveries: %w", err)
	}
	return res.RowsAffected()
}

func scanDeliveryRow(scanner rowScanner) (core.Delivery, error) {
	var (
		del         core.Delivery
		headersRaw  []byte
		status      string
		lockedUntil sql.NullTime
		deliveredAt sql.NullTime
	)
	err := scanner.Scan(
		&del.ID,
		&del.EndpointID,
		&del.EventType,
		&del.Payload,
		&headersRaw,
		&status,
		&del.Attempts,
		&del.MaxAttempts,
		&del.AvailableAt,
		&lockedUntil,
		&del.LockedBy,
		&del.LastError,
		&del.CreatedAt,
		&deliveredAt,
	)
	if err != nil {
		return core.Delivery{}, err
	}
	del.Status = core.DeliveryStatus(status)
	if len(headersRaw) > 0 {
		if err := json.Unmarshal(headersRaw, &del.Headers); err != nil {
			return core.Delivery{}, fmt.Errorf("unmarshal headers: %w", err)
		}
	}
	del.AvailableAt = del.AvailableAt.UTC()
	del.CreatedAt = del.CreatedAt.UTC()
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
