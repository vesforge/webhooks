package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/vesforge/webhooks/core"
)

var (
	_ core.FencedDeliveryStore     = (*DeliveryStore)(nil)
	_ core.FencedDeliveryStore     = (*Store)(nil)
	_ core.EndpointFailureResetter = (*EndpointStore)(nil)
	_ core.EndpointFailureResetter = (*Store)(nil)
	_ core.HalfOpenProbeReleaser   = (*EndpointStore)(nil)
	_ core.HalfOpenProbeReleaser   = (*Store)(nil)
)

// execFenced runs an UPDATE whose WHERE clause fences on id, locked_by and attempts and maps
// zero affected rows to core.ErrLeaseLost.
func (d *DeliveryStore) execFenced(ctx context.Context, op, query string, args ...any) error {
	res, err := d.store.db.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("postgres: %s: %w", op, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("postgres: %s rows affected: %w", op, err)
	}
	if affected == 0 {
		return core.ErrLeaseLost
	}
	return nil
}

// MarkDeliveredFenced is MarkDelivered fenced on the claimed attempt counter.
func (d *DeliveryStore) MarkDeliveredFenced(ctx context.Context, id, workerID string, attempts int, deliveredAt time.Time) error {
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
		WHERE id = $2 AND status = 'processing' AND locked_by = $3 AND attempts = $4
	`, d.store.tableName("webhook_deliveries"))
	return d.execFenced(ctx, "mark delivered", query, deliveredAt.UTC(), id, workerID, attempts)
}

// MarkRetryFenced is MarkRetry fenced on the claimed attempt counter.
func (d *DeliveryStore) MarkRetryFenced(ctx context.Context, id, workerID string, attempts int, errMsg string, nextAvailableAt time.Time) error {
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
		WHERE id = $3 AND status = 'processing' AND locked_by = $4 AND attempts = $5
	`, d.store.tableName("webhook_deliveries"))
	return d.execFenced(ctx, "mark retry", query, core.SanitizeUTF8(errMsg, 4096), nextAvailableAt.UTC(), id, workerID, attempts)
}

// RescheduleDeferredFenced is RescheduleDeferred fenced on the claimed attempt counter.
func (d *DeliveryStore) RescheduleDeferredFenced(ctx context.Context, id, workerID string, attempts int, reason string, nextAvailableAt time.Time) error {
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
		WHERE id = $3 AND status = 'processing' AND locked_by = $4 AND attempts = $5
	`, d.store.tableName("webhook_deliveries"))
	return d.execFenced(ctx, "reschedule deferred", query, core.SanitizeUTF8(reason, 4096), nextAvailableAt.UTC(), id, workerID, attempts)
}

// MarkDeadFenced is MarkDead fenced on the claimed attempt counter.
func (d *DeliveryStore) MarkDeadFenced(ctx context.Context, id, workerID string, attempts int, errMsg string) error {
	if workerID == "" {
		return core.ErrEmptyWorkerID
	}
	query := fmt.Sprintf(`
		UPDATE %s
		SET status = 'dead',
		    locked_by = '',
		    locked_until = NULL,
		    last_error = $1
		WHERE id = $2 AND status = 'processing' AND locked_by = $3 AND attempts = $4
	`, d.store.tableName("webhook_deliveries"))
	return d.execFenced(ctx, "mark dead", query, core.SanitizeUTF8(errMsg, 4096), id, workerID, attempts)
}

// ResetEndpointFailures zeroes consecutive_failures only while the circuit is closed.
func (e *EndpointStore) ResetEndpointFailures(ctx context.Context, id string, now time.Time) error {
	if id == "" {
		return core.ErrEmptyEndpointID
	}
	query := fmt.Sprintf(`
		UPDATE %s
		SET consecutive_failures = 0,
		    updated_at = $2
		WHERE id = $1 AND circuit_state = 'closed' AND consecutive_failures > 0
	`, e.store.tableName("webhook_endpoints"))
	if _, err := e.store.txOrDB(ctx).ExecContext(ctx, query, id, now.UTC()); err != nil {
		return fmt.Errorf("postgres: reset endpoint failures: %w", err)
	}
	return nil
}

// ResetEndpointFailures implements core.EndpointFailureResetter.
func (s *Store) ResetEndpointFailures(ctx context.Context, id string, now time.Time) error {
	return s.Endpoints().ResetEndpointFailures(ctx, id, now)
}

// MarkDeliveredFenced implements core.FencedDeliveryStore.
func (s *Store) MarkDeliveredFenced(ctx context.Context, id, workerID string, attempts int, deliveredAt time.Time) error {
	return s.Deliveries().MarkDeliveredFenced(ctx, id, workerID, attempts, deliveredAt)
}

// MarkRetryFenced implements core.FencedDeliveryStore.
func (s *Store) MarkRetryFenced(ctx context.Context, id, workerID string, attempts int, errMsg string, nextAvailableAt time.Time) error {
	return s.Deliveries().MarkRetryFenced(ctx, id, workerID, attempts, errMsg, nextAvailableAt)
}

// RescheduleDeferredFenced implements core.FencedDeliveryStore.
func (s *Store) RescheduleDeferredFenced(ctx context.Context, id, workerID string, attempts int, reason string, nextAvailableAt time.Time) error {
	return s.Deliveries().RescheduleDeferredFenced(ctx, id, workerID, attempts, reason, nextAvailableAt)
}

// MarkDeadFenced implements core.FencedDeliveryStore.
func (s *Store) MarkDeadFenced(ctx context.Context, id, workerID string, attempts int, errMsg string) error {
	return s.Deliveries().MarkDeadFenced(ctx, id, workerID, attempts, errMsg)
}

// ReleaseHalfOpenProbe returns a half_open circuit to open so the probe can be re-acquired
// immediately, fenced on probeLeaseUntil.
func (e *EndpointStore) ReleaseHalfOpenProbe(ctx context.Context, id string, probeLeaseUntil, now time.Time) error {
	if id == "" {
		return core.ErrEmptyEndpointID
	}
	if probeLeaseUntil.IsZero() {
		return nil
	}
	query := fmt.Sprintf(`
		UPDATE %s
		SET circuit_state = 'open',
		    circuit_open_until = $2,
		    updated_at = $2
		WHERE id = $1 AND circuit_state = 'half_open' AND circuit_open_until = $3
	`, e.store.tableName("webhook_endpoints"))
	if _, err := e.store.txOrDB(ctx).ExecContext(ctx, query, id, now.UTC().Truncate(time.Microsecond), probeLeaseUntil.UTC().Truncate(time.Microsecond)); err != nil {
		return fmt.Errorf("postgres: release half-open probe: %w", err)
	}
	return nil
}

// ReleaseHalfOpenProbe implements core.HalfOpenProbeReleaser.
func (s *Store) ReleaseHalfOpenProbe(ctx context.Context, id string, probeLeaseUntil, now time.Time) error {
	return s.Endpoints().ReleaseHalfOpenProbe(ctx, id, probeLeaseUntil, now)
}
