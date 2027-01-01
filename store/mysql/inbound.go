package mysql

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/vesforge/webhooks/core"
)

var _ core.InboundStore = (*InboundStore)(nil)

// InboundStore implements core.InboundStore for MySQL 8+.
type InboundStore struct {
	store *Store
}

// RecordIfAbsent atomically inserts (source, eventID) or reclaims an expired row
// in a single statement so InnoDB acquires an X-lock directly on duplicate keys without
// S->X lock upgrades or PruneInbound race drops. LAST_INSERT_ID distinguishes fresh (0),
// reclaimed (1), and active duplicate (2) under both clientFoundRows=false and clientFoundRows=true.
// When called inside a caller transaction on a duplicate or expired-reclaim key,
// LAST_INSERT_ID(1)/(2) overwrites the connection's session LAST_INSERT_ID() value.
func (i *InboundStore) RecordIfAbsent(ctx context.Context, source, eventID string, receivedAt, expiresAt time.Time) (bool, error) {
	if err := core.ValidateInboundKey(source, eventID); err != nil {
		return false, err
	}
	table := i.store.tableName("webhook_inbound_events")
	nowUTC := receivedAt.UTC().Truncate(time.Microsecond)
	expUTC := expiresAt.UTC().Truncate(time.Microsecond)

	query := fmt.Sprintf(`
		INSERT INTO %s (source, event_id, received_at, expires_at)
		VALUES (?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			received_at = IF(expires_at <= ?, ?, received_at),
			expires_at  = IF(expires_at <= ?, IF(LAST_INSERT_ID(1), ?, ?), IF(LAST_INSERT_ID(2), expires_at, expires_at))
	`, table)

	args := []any{
		source, eventID, nowUTC, expUTC,
		nowUTC, nowUTC,
		nowUTC, expUTC, expUTC,
	}

	recordOnce := func(exec core.DBTX) (bool, error) {
		res, err := exec.ExecContext(ctx, query, args...)
		if err != nil {
			return false, fmt.Errorf("mysql: record inbound event: %w", err)
		}
		lastID, err := res.LastInsertId()
		if err != nil {
			return false, fmt.Errorf("mysql: inbound last insert id: %w", err)
		}
		// 0 = fresh insert, 1 = expired row reclaimed, 2 = active duplicate.
		return lastID != 2, nil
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
	if err := core.ValidateInboundKey(source, eventID); err != nil {
		return err
	}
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
	table := i.store.tableName("webhook_inbound_events")
	cutoff := expiredBefore.UTC().Truncate(time.Microsecond)
	selectQuery := fmt.Sprintf(`
		SELECT source, event_id
		FROM %s
		WHERE expires_at < ?
		ORDER BY expires_at ASC, source ASC, event_id ASC
		LIMIT ?
		FOR UPDATE SKIP LOCKED
	`, table)

	var deleted int64
	err := i.store.retryDeadlock(ctx, func() error {
		tx, err := i.store.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
		if err != nil {
			return fmt.Errorf("mysql: begin prune inbound tx: %w", err)
		}
		defer func() { _ = tx.Rollback() }()

		rows, err := tx.QueryContext(ctx, selectQuery, cutoff, limit)
		if err != nil {
			return fmt.Errorf("mysql: select inbound rows to prune: %w", err)
		}
		type inboundKey struct {
			source  string
			eventID string
		}
		var keys []inboundKey
		for rows.Next() {
			var k inboundKey
			if err := rows.Scan(&k.source, &k.eventID); err != nil {
				_ = rows.Close()
				return fmt.Errorf("mysql: scan inbound row to prune: %w", err)
			}
			keys = append(keys, k)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("mysql: iterate inbound rows to prune: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("mysql: close inbound prune rows: %w", err)
		}
		if len(keys) == 0 {
			return tx.Commit()
		}

		chunkSize := batchChunkSize / 2
		var totalDeleted int64
		for start := 0; start < len(keys); start += chunkSize {
			end := min(start+chunkSize, len(keys))
			chunk := keys[start:end]

			placeholders := make([]string, len(chunk))
			args := make([]any, 0, len(chunk)*2+1)
			for idx, k := range chunk {
				placeholders[idx] = "(?, ?)"
				args = append(args, k.source, k.eventID)
			}
			args = append(args, cutoff)

			delQuery := fmt.Sprintf(`
				DELETE FROM %s
				WHERE (source, event_id) IN (%s)
				  AND expires_at < ?
			`, table, strings.Join(placeholders, ", "))

			res, err := tx.ExecContext(ctx, delQuery, args...)
			if err != nil {
				return fmt.Errorf("mysql: prune inbound events: %w", err)
			}
			affected, err := res.RowsAffected()
			if err != nil {
				return fmt.Errorf("mysql: prune inbound rows affected: %w", err)
			}
			totalDeleted += affected
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("mysql: commit prune inbound tx: %w", err)
		}
		deleted = totalDeleted
		return nil
	})
	return deleted, err
}
