package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/vesforge/webhooks/core"
)

var _ core.InboundStore = (*InboundStore)(nil)

// InboundStore implements core.InboundStore for PostgreSQL.
type InboundStore struct {
	store *Store
}

// RecordIfAbsent inserts (source, eventID) using an active transaction from ctx when present,
// or reclaims an expired entry whose expires_at <= receivedAt.
// It returns true when the event was recorded or reclaimed, or false when an active marker exists.
func (i *InboundStore) RecordIfAbsent(ctx context.Context, source, eventID string, receivedAt, expiresAt time.Time) (bool, error) {
	if err := core.ValidateInboundKey(source, eventID); err != nil {
		return false, err
	}
	table := i.store.tableName("webhook_inbound_events")
	query := fmt.Sprintf(`
		INSERT INTO %s AS e (source, event_id, received_at, expires_at)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (source, event_id) DO UPDATE
		SET received_at = EXCLUDED.received_at,
		    expires_at = EXCLUDED.expires_at
		WHERE e.expires_at <= EXCLUDED.received_at
	`, table)

	res, err := i.store.txOrDB(ctx).ExecContext(ctx, query,
		source,
		eventID,
		receivedAt.UTC(),
		expiresAt.UTC(),
	)
	if err != nil {
		return false, fmt.Errorf("postgres: record inbound event: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("postgres: inbound rows affected: %w", err)
	}
	return affected > 0, nil
}

// DeleteInbound removes an inbound deduplication marker so retries can be processed again.
func (i *InboundStore) DeleteInbound(ctx context.Context, source, eventID string) error {
	if err := core.ValidateInboundKey(source, eventID); err != nil {
		return err
	}
	query := fmt.Sprintf(`DELETE FROM %s WHERE source = $1 AND event_id = $2`, i.store.tableName("webhook_inbound_events"))
	if _, err := i.store.txOrDB(ctx).ExecContext(ctx, query, source, eventID); err != nil {
		return fmt.Errorf("postgres: delete inbound event: %w", err)
	}
	return nil
}

// PruneInbound deletes up to limit expired inbound records older than expiredBefore.
func (i *InboundStore) PruneInbound(ctx context.Context, expiredBefore time.Time, limit int) (int64, error) {
	if limit <= 0 {
		limit = 1000
	}
	table := i.store.tableName("webhook_inbound_events")
	query := fmt.Sprintf(`
		WITH doomed AS (
			SELECT source, event_id
			FROM %s
			WHERE expires_at < $1
			LIMIT $2
			FOR UPDATE SKIP LOCKED
		)
		DELETE FROM %s AS e
		USING doomed
		WHERE e.source = doomed.source
		  AND e.event_id = doomed.event_id
		  AND e.expires_at < $1
	`, table, table)

	res, err := i.store.db.ExecContext(ctx, query, expiredBefore.UTC(), limit)
	if err != nil {
		return 0, fmt.Errorf("postgres: prune inbound events: %w", err)
	}
	return res.RowsAffected()
}
