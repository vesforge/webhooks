// Package postgres implements core.Store using database/sql for PostgreSQL.
package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/vesforge/webhooks/core"
)

var _ core.AttemptStore = (*AttemptStore)(nil)

// AttemptStore implements core.AttemptStore for PostgreSQL.
type AttemptStore struct {
	store *Store
}

// RecordAttempt persists an HTTP delivery attempt entry, sanitizing response and error strings
// for UTF-8 validity and bounded length.
func (a *AttemptStore) RecordAttempt(ctx context.Context, attempt core.DeliveryAttempt) error {
	if err := core.ValidateAttempt(attempt); err != nil {
		return err
	}
	createdAt := attempt.CreatedAt.UTC()
	if attempt.CreatedAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	id := attempt.ID
	if id == "" {
		id = core.GenerateID(createdAt)
	}

	query := fmt.Sprintf(`
		INSERT INTO %s (
			id, delivery_id, endpoint_id, attempt_number,
			status_code, response_body, error_message, duration_ms, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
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
		return fmt.Errorf("postgres: record delivery attempt: %w", err)
	}
	return nil
}

// ListAttempts returns delivery attempts for deliveryID ordered chronologically
// (created_at ASC, attempt_number ASC, id ASC).
func (a *AttemptStore) ListAttempts(ctx context.Context, deliveryID string) ([]core.DeliveryAttempt, error) {
	query := fmt.Sprintf(`
		SELECT id, delivery_id, endpoint_id, attempt_number,
		       status_code, response_body, error_message, duration_ms, created_at
		FROM %s
		WHERE delivery_id = $1
		ORDER BY created_at ASC, attempt_number ASC, id ASC
	`, a.store.tableName("webhook_delivery_attempts"))

	rows, err := a.store.txOrDB(ctx).QueryContext(ctx, query, deliveryID)
	if err != nil {
		return nil, fmt.Errorf("postgres: list delivery attempts: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var attempts []core.DeliveryAttempt
	for rows.Next() {
		var att core.DeliveryAttempt
		if scanErr := rows.Scan(
			&att.ID,
			&att.DeliveryID,
			&att.EndpointID,
			&att.AttemptNumber,
			&att.StatusCode,
			&att.ResponseBody,
			&att.ErrorMessage,
			&att.DurationMs,
			&att.CreatedAt,
		); scanErr != nil {
			return nil, fmt.Errorf("postgres: scan delivery attempt: %w", scanErr)
		}
		att.CreatedAt = att.CreatedAt.UTC()
		attempts = append(attempts, att)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: iterate delivery attempts: %w", err)
	}
	return attempts, nil
}
