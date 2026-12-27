package mysql

import (
	"context"
	"fmt"
	"time"

	"github.com/vesforge/webhooks/core"
)

var _ core.InboundStore = (*InboundStore)(nil)

// InboundStore implements core.InboundStore for MySQL 8+.
type InboundStore struct {
	store *Store
}

// RecordIfAbsent inserts (source, eventID) using INSERT IGNORE first.
// When an active caller transaction is present, it executes a single INSERT IGNORE on that transaction.
// Otherwise, if the row already exists and has expired, it deletes and re-inserts under bounded 1213 deadlock retry.
func (i *InboundStore) RecordIfAbsent(ctx context.Context, source, eventID string, receivedAt, expiresAt time.Time) (bool, error) {
	table := i.store.tableName("webhook_inbound_events")
	nowUTC := receivedAt.UTC()
	expUTC := expiresAt.UTC()

	insertQuery := fmt.Sprintf(`
		INSERT IGNORE INTO %s (source, event_id, received_at, expires_at)
		VALUES (?, ?, ?, ?)
	`, table)

	if tx := i.store.txOrNil(ctx); tx != nil {
		res, err := tx.ExecContext(ctx, insertQuery, source, eventID, nowUTC, expUTC)
		if err != nil {
			return false, fmt.Errorf("mysql: record inbound event: %w", err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return false, fmt.Errorf("mysql: inbound rows affected: %w", err)
		}
		return affected > 0, nil
	}

	deleteExpiredQuery := fmt.Sprintf(`
		DELETE FROM %s
		WHERE source = ? AND event_id = ? AND expires_at <= ?
	`, table)

	var inserted bool
	err := i.store.retryDeadlock(ctx, func() error {
		res, err := i.store.db.ExecContext(ctx, insertQuery, source, eventID, nowUTC, expUTC)
		if err != nil {
			return fmt.Errorf("mysql: record inbound event: %w", err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("mysql: inbound rows affected: %w", err)
		}
		if affected > 0 {
			inserted = true
			return nil
		}

		delRes, err := i.store.db.ExecContext(ctx, deleteExpiredQuery, source, eventID, nowUTC)
		if err != nil {
			return fmt.Errorf("mysql: delete expired inbound event: %w", err)
		}
		deleted, err := delRes.RowsAffected()
		if err != nil {
			return fmt.Errorf("mysql: expired inbound rows affected: %w", err)
		}
		if deleted == 0 {
			inserted = false
			return nil
		}

		reinsertRes, err := i.store.db.ExecContext(ctx, insertQuery, source, eventID, nowUTC, expUTC)
		if err != nil {
			return fmt.Errorf("mysql: reinsert reclaimed inbound event: %w", err)
		}
		reinserted, err := reinsertRes.RowsAffected()
		if err != nil {
			return fmt.Errorf("mysql: reclaimed inbound rows affected: %w", err)
		}
		inserted = reinserted > 0
		return nil
	})
	if err != nil {
		return false, err
	}
	return inserted, nil
}

// PruneInbound deletes up to limit expired inbound records older than expiredBefore.
func (i *InboundStore) PruneInbound(ctx context.Context, expiredBefore time.Time, limit int) (int64, error) {
	if limit <= 0 {
		limit = 1000
	}
	query := fmt.Sprintf(`
		DELETE FROM %s
		WHERE expires_at < ?
		LIMIT ?
	`, i.store.tableName("webhook_inbound_events"))

	res, err := i.store.db.ExecContext(ctx, query, expiredBefore.UTC(), limit)
	if err != nil {
		return 0, fmt.Errorf("mysql: prune inbound events: %w", err)
	}
	return res.RowsAffected()
}
