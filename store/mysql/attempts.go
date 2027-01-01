// Package mysql implements core.Store using database/sql for MySQL 8+ and MariaDB 10.6+.
package mysql

import (
	"context"
	"fmt"
	"time"

	"github.com/vesforge/webhooks/core"
)

var _ core.AttemptStore = (*AttemptStore)(nil)

// AttemptStore implements core.AttemptStore for MySQL 8+.
type AttemptStore struct {
	store *Store
}

// RecordAttempt appends an HTTP delivery attempt entry, sanitizing UTF-8 strings before storage.
func (a *AttemptStore) RecordAttempt(ctx context.Context, attempt core.DeliveryAttempt) error {
	if err := core.ValidateAttempt(attempt); err != nil {
		return err
	}
	id := attempt.ID
	if id == "" {
		id = core.GenerateID(attempt.CreatedAt)
	}
	createdAt := attempt.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC().Truncate(time.Microsecond)
	} else {
		createdAt = createdAt.UTC().Truncate(time.Microsecond)
	}

	query := fmt.Sprintf(`
		INSERT INTO %s (
			id, delivery_id, endpoint_id, attempt_number,
			status_code, response_body, error_message, duration_ms, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, a.store.tableName("webhook_delivery_attempts"))

	_, err := a.store.txOrDB(ctx).ExecContext(ctx, query,
		id,
		attempt.DeliveryID,
		attempt.EndpointID,
		attempt.AttemptNumber,
		attempt.StatusCode,
		core.SanitizeUTF8(attempt.ResponseBody, 4096),
		core.SanitizeUTF8(attempt.ErrorMessage, 4096),
		attempt.DurationMs,
		createdAt,
	)
	if err != nil {
		return fmt.Errorf("mysql: record attempt: %w", err)
	}
	return nil
}

// ListAttempts returns attempts for deliveryID ordered chronologically by created_at ASC, attempt_number ASC, id ASC.
func (a *AttemptStore) ListAttempts(ctx context.Context, deliveryID string) ([]core.DeliveryAttempt, error) {
	query := fmt.Sprintf(`
		SELECT id, delivery_id, endpoint_id, attempt_number,
		       status_code, response_body, error_message, duration_ms, created_at
		FROM %s
		WHERE delivery_id = ?
		ORDER BY created_at ASC, attempt_number ASC, id ASC
	`, a.store.tableName("webhook_delivery_attempts"))

	rows, err := a.store.txOrDB(ctx).QueryContext(ctx, query, deliveryID)
	if err != nil {
		return nil, fmt.Errorf("mysql: list attempts: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var attempts []core.DeliveryAttempt
	for rows.Next() {
		var (
			att       core.DeliveryAttempt
			createdAt time.Time
		)
		if err := rows.Scan(
			&att.ID,
			&att.DeliveryID,
			&att.EndpointID,
			&att.AttemptNumber,
			&att.StatusCode,
			&att.ResponseBody,
			&att.ErrorMessage,
			&att.DurationMs,
			&createdAt,
		); err != nil {
			return nil, fmt.Errorf("mysql: scan attempt: %w", err)
		}
		att.CreatedAt = createdAt.UTC()
		attempts = append(attempts, att)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("mysql: iterate attempts: %w", err)
	}
	return attempts, nil
}
