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
// When the row already exists and has expired, it deletes and re-inserts on the active
// caller transaction (when present) or under bounded deadlock retry.
func (i *InboundStore) RecordIfAbsent(ctx context.Context, source, eventID string, receivedAt, expiresAt time.Time) (bool, error) {
	table := i.store.tableName("webhook_inbound_events")
	nowUTC := receivedAt.UTC()
	expUTC := expiresAt.UTC()

	insertQuery := fmt.Sprintf(`
		INSERT IGNORE INTO %s (source, event_id, received_at, expires_at)
		VALUES (?, ?, ?, ?)
	`, table)
	deleteExpiredQuery := fmt.Sprintf(`
		DELETE FROM %s
		WHERE source = ? AND event_id = ? AND expires_at <= ?
	`, table)

	recordOnce := func(exec core.DBTX) (bool, error) {
		res, err := exec.ExecContext(ctx, insertQuery, source, eventID, nowUTC, expUTC)
		if err != nil {
			return false, fmt.Errorf("mysql: record inbound event: %w", err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return false, fmt.Errorf("mysql: inbound rows affected: %w", err)
		}
		if affected > 0 {
			return true, nil
		}

		delRes, err := exec.ExecContext(ctx, deleteExpiredQuery, source, eventID, nowUTC)
		if err != nil {
			return false, fmt.Errorf("mysql: delete expired inbound event: %w", err)
		}
		deleted, err := delRes.RowsAffected()
		if err != nil {
			return false, fmt.Errorf("mysql: expired inbound rows affected: %w", err)
		}
		if deleted == 0 {
			return false, nil
		}

		reinsertRes, err := exec.ExecContext(ctx, insertQuery, source, eventID, nowUTC, expUTC)
		if err != nil {
			return false, fmt.Errorf("mysql: reinsert reclaimed inbound event: %w", err)
		}
		reinserted, err := reinsertRes.RowsAffected()
		if err != nil {
			return false, fmt.Errorf("mysql: reclaimed inbound rows affected: %w", err)
		}
		return reinserted > 0, nil
	}

	if tx := i.store.txOrNil(ctx); tx != nil {
		return recordOnce(tx)
	}

	var inserted bool
	err := i.store.retryDeadlock(ctx, func() error {
		ok, err := recordOnce(i.store.db)
		if err != nil {
			return err
		}
		inserted = ok
		return nil
	})
	if err != nil {
		return false, err
	}
	return inserted, nil
}

// DeleteInbound removes an inbound deduplication marker so retries can be processed again.
func (i *InboundStore) DeleteInbound(ctx context.Context, source, eventID string) error {
	query := fmt.Sprintf(`DELETE FROM %s WHERE source = ? AND event_id = ?`, i.store.tableName("webhook_inbound_events"))
	if _, err := i.store.txOrDB(ctx).ExecContext(ctx, query, source, eventID); err != nil {
		return fmt.Errorf("mysql: delete inbound event: %w", err)
	}
	return nil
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
