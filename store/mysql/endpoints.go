package mysql

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/vesforge/webhooks/core"
)

var _ core.EndpointStore = (*EndpointStore)(nil)

// EndpointStore implements core.EndpointStore for MySQL 8+.
type EndpointStore struct {
	store *Store
}

// CreateEndpoint persists a new endpoint, returning core.ErrEndpointAlreadyExists on duplicate IDs.
func (e *EndpointStore) CreateEndpoint(ctx context.Context, ep core.Endpoint) error {
	if ep.ID == "" {
		return core.ErrEmptyEndpointID
	}
	if ep.URL == "" {
		return core.ErrEmptyURL
	}

	status := ep.Status
	if status == "" {
		status = core.EndpointActive
	}
	circuitState := ep.CircuitState
	if circuitState == "" {
		circuitState = core.CircuitClosed
	}
	createdAt := ep.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	} else {
		createdAt = createdAt.UTC()
	}
	updatedAt := ep.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = createdAt
	} else {
		updatedAt = updatedAt.UTC()
	}

	eventTypesJSON, err := marshalStringSlice(ep.EventTypes)
	if err != nil {
		return fmt.Errorf("mysql: marshal event types: %w", err)
	}
	metadataJSON, err := marshalStringMap(ep.Metadata)
	if err != nil {
		return fmt.Errorf("mysql: marshal metadata: %w", err)
	}

	query := fmt.Sprintf(`
		INSERT IGNORE INTO %s (
			id, url, secret, previous_secret, previous_secret_expires_at,
			event_types, status, consecutive_failures, circuit_state, circuit_open_until,
			disabled_at, disabled_reason, metadata, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, e.store.tableName("webhook_endpoints"))

	res, err := e.store.txOrDB(ctx).ExecContext(ctx, query,
		ep.ID,
		ep.URL,
		ep.Secret,
		ep.PreviousSecret,
		nullableTime(ep.PreviousSecretExpiresAt),
		eventTypesJSON,
		string(status),
		ep.ConsecutiveFailures,
		string(circuitState),
		nullableTime(ep.CircuitOpenUntil),
		nullableTime(ep.DisabledAt),
		core.SanitizeUTF8(ep.DisabledReason, 4096),
		metadataJSON,
		createdAt,
		updatedAt,
	)
	if err != nil {
		return fmt.Errorf("mysql: create endpoint: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("mysql: create endpoint rows affected: %w", err)
	}
	if affected == 0 {
		return core.ErrEndpointAlreadyExists
	}
	return nil
}

// GetEndpoint returns an endpoint by ID or core.ErrEndpointNotFound.
func (e *EndpointStore) GetEndpoint(ctx context.Context, id string) (core.Endpoint, error) {
	if id == "" {
		return core.Endpoint{}, core.ErrEmptyEndpointID
	}

	query := fmt.Sprintf(`
		SELECT id, url, secret, previous_secret, previous_secret_expires_at,
		       event_types, status, consecutive_failures, circuit_state, circuit_open_until,
		       disabled_at, disabled_reason, metadata, created_at, updated_at
		FROM %s
		WHERE id = ?
	`, e.store.tableName("webhook_endpoints"))

	row := e.store.txOrDB(ctx).QueryRowContext(ctx, query, id)
	ep, err := scanEndpoint(row)
	if errors.Is(err, sql.ErrNoRows) {
		return core.Endpoint{}, core.ErrEndpointNotFound
	}
	if err != nil {
		return core.Endpoint{}, fmt.Errorf("mysql: get endpoint: %w", err)
	}
	return ep, nil
}

// ListEndpointsForEvent returns active endpoints subscribed to eventType (or all events) sorted by ID.
func (e *EndpointStore) ListEndpointsForEvent(ctx context.Context, eventType string) ([]core.Endpoint, error) {
	query := fmt.Sprintf(`
		SELECT id, url, secret, previous_secret, previous_secret_expires_at,
		       event_types, status, consecutive_failures, circuit_state, circuit_open_until,
		       disabled_at, disabled_reason, metadata, created_at, updated_at
		FROM %s
		WHERE status = 'active'
		ORDER BY id ASC
	`, e.store.tableName("webhook_endpoints"))

	rows, err := e.store.txOrDB(ctx).QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("mysql: list endpoints for event: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var matched []core.Endpoint
	for rows.Next() {
		ep, err := scanEndpoint(rows)
		if err != nil {
			return nil, fmt.Errorf("mysql: scan endpoint: %w", err)
		}
		if len(ep.EventTypes) == 0 || slices.Contains(ep.EventTypes, eventType) {
			matched = append(matched, ep)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("mysql: iterate endpoints: %w", err)
	}
	return matched, nil
}

// ListEndpoints returns endpoints matching filter ordered by ID.
func (e *EndpointStore) ListEndpoints(ctx context.Context, filter core.EndpointFilter) ([]core.Endpoint, error) {
	table := e.store.tableName("webhook_endpoints")
	var (
		query string
		args  []any
	)
	if filter.Status != "" {
		query = fmt.Sprintf(`
			SELECT id, url, secret, previous_secret, previous_secret_expires_at,
			       event_types, status, consecutive_failures, circuit_state, circuit_open_until,
			       disabled_at, disabled_reason, metadata, created_at, updated_at
			FROM %s
			WHERE status = ?
			ORDER BY id ASC
		`, table)
		args = append(args, string(filter.Status))
	} else {
		query = fmt.Sprintf(`
			SELECT id, url, secret, previous_secret, previous_secret_expires_at,
			       event_types, status, consecutive_failures, circuit_state, circuit_open_until,
			       disabled_at, disabled_reason, metadata, created_at, updated_at
			FROM %s
			ORDER BY id ASC
		`, table)
	}

	rows, err := e.store.txOrDB(ctx).QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("mysql: list endpoints: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var matched []core.Endpoint
	for rows.Next() {
		ep, err := scanEndpoint(rows)
		if err != nil {
			return nil, fmt.Errorf("mysql: scan endpoint: %w", err)
		}
		if filter.EventType != "" && len(ep.EventTypes) > 0 && !slices.Contains(ep.EventTypes, filter.EventType) {
			continue
		}
		matched = append(matched, ep)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("mysql: iterate endpoints: %w", err)
	}

	if filter.Offset > 0 {
		if filter.Offset >= len(matched) {
			return nil, nil
		}
		matched = matched[filter.Offset:]
	}
	if filter.Limit > 0 && filter.Limit < len(matched) {
		matched = matched[:filter.Limit]
	}
	return matched, nil
}

// RecordEndpointSuccess resets consecutive failures and closes the circuit breaker.
func (e *EndpointStore) RecordEndpointSuccess(ctx context.Context, id string, now time.Time) error {
	if id == "" {
		return core.ErrEmptyEndpointID
	}
	table := e.store.tableName("webhook_endpoints")
	query := fmt.Sprintf(`
		UPDATE %s
		SET consecutive_failures = 0,
		    circuit_state = 'closed',
		    circuit_open_until = NULL,
		    updated_at = ?
		WHERE id = ?
	`, table)

	res, err := e.store.db.ExecContext(ctx, query, now.UTC(), id)
	if err != nil {
		return fmt.Errorf("mysql: record endpoint success: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("mysql: record endpoint success rows affected: %w", err)
	}
	if affected == 0 {
		exists, checkErr := e.endpointExists(ctx, id)
		if checkErr != nil {
			return checkErr
		}
		if !exists {
			return core.ErrEndpointNotFound
		}
	}
	return nil
}

// RecordEndpointFailure atomically increments consecutive failures and applies circuit-open / auto-disable thresholds.
func (e *EndpointStore) RecordEndpointFailure(ctx context.Context, id string, failureThreshold int, cooldown time.Duration, autoDisableThreshold int, reason string, now time.Time) (core.Endpoint, error) {
	if id == "" {
		return core.Endpoint{}, core.ErrEmptyEndpointID
	}

	table := e.store.tableName("webhook_endpoints")
	selectQuery := fmt.Sprintf(`
		SELECT id, url, secret, previous_secret, previous_secret_expires_at,
		       event_types, status, consecutive_failures, circuit_state, circuit_open_until,
		       disabled_at, disabled_reason, metadata, created_at, updated_at
		FROM %s
		WHERE id = ?
		FOR UPDATE
	`, table)
	updateQuery := fmt.Sprintf(`
		UPDATE %s
		SET status = ?,
		    consecutive_failures = ?,
		    circuit_state = ?,
		    circuit_open_until = ?,
		    disabled_at = ?,
		    disabled_reason = ?,
		    updated_at = ?
		WHERE id = ?
	`, table)

	policy := core.FailurePolicy{
		FailureThreshold:     failureThreshold,
		Cooldown:             cooldown,
		AutoDisableThreshold: autoDisableThreshold,
		DisableReason:        core.SanitizeUTF8(reason, 4096),
	}

	var updated core.Endpoint
	err := e.store.retryDeadlock(ctx, func() error {
		tx, err := e.store.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("mysql: begin endpoint failure tx: %w", err)
		}
		defer func() { _ = tx.Rollback() }()

		ep, err := scanEndpoint(tx.QueryRowContext(ctx, selectQuery, id))
		if errors.Is(err, sql.ErrNoRows) {
			return core.ErrEndpointNotFound
		}
		if err != nil {
			return fmt.Errorf("mysql: lock endpoint for failure: %w", err)
		}

		tr := policy.Apply(ep, now)
		if _, err := tx.ExecContext(ctx, updateQuery,
			string(tr.Endpoint.Status),
			tr.Endpoint.ConsecutiveFailures,
			string(tr.Endpoint.CircuitState),
			nullableTime(tr.Endpoint.CircuitOpenUntil),
			nullableTime(tr.Endpoint.DisabledAt),
			tr.Endpoint.DisabledReason,
			tr.Endpoint.UpdatedAt,
			id,
		); err != nil {
			return fmt.Errorf("mysql: update endpoint failure: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("mysql: commit endpoint failure tx: %w", err)
		}
		updated = tr.Endpoint
		return nil
	})
	if err != nil {
		return core.Endpoint{}, err
	}
	return updated, nil
}

// TryAcquireHalfOpenProbe atomically transitions an active open or expired half_open circuit
// whose cooldown or probe lease has elapsed to half_open.
func (e *EndpointStore) TryAcquireHalfOpenProbe(ctx context.Context, id string, now time.Time, probeLease time.Duration) (bool, error) {
	if id == "" {
		return false, core.ErrEmptyEndpointID
	}

	nowUTC := now.UTC()
	leaseUntil := nowUTC.Add(probeLease)
	query := fmt.Sprintf(`
		UPDATE %s
		SET circuit_state = 'half_open',
		    circuit_open_until = ?,
		    updated_at = ?
		WHERE id = ?
		  AND status = 'active'
		  AND (circuit_state = 'open' OR circuit_state = 'half_open')
		  AND (circuit_open_until IS NULL OR circuit_open_until <= ?)
	`, e.store.tableName("webhook_endpoints"))

	res, err := e.store.db.ExecContext(ctx, query, leaseUntil, nowUTC, id, nowUTC)
	if err != nil {
		return false, fmt.Errorf("mysql: try acquire half-open probe: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("mysql: half-open probe rows affected: %w", err)
	}
	return affected > 0, nil
}

// EnableEndpoint activates an endpoint and resets its failure counter and circuit state.
func (e *EndpointStore) EnableEndpoint(ctx context.Context, id string, now time.Time) error {
	if id == "" {
		return core.ErrEmptyEndpointID
	}
	query := fmt.Sprintf(`
		UPDATE %s
		SET status = 'active',
		    consecutive_failures = 0,
		    circuit_state = 'closed',
		    circuit_open_until = NULL,
		    disabled_at = NULL,
		    disabled_reason = '',
		    updated_at = ?
		WHERE id = ?
	`, e.store.tableName("webhook_endpoints"))

	res, err := e.store.db.ExecContext(ctx, query, now.UTC(), id)
	if err != nil {
		return fmt.Errorf("mysql: enable endpoint: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("mysql: enable endpoint rows affected: %w", err)
	}
	if affected == 0 {
		exists, checkErr := e.endpointExists(ctx, id)
		if checkErr != nil {
			return checkErr
		}
		if !exists {
			return core.ErrEndpointNotFound
		}
	}
	return nil
}

// DisableEndpoint disables an endpoint with an administrative reason.
func (e *EndpointStore) DisableEndpoint(ctx context.Context, id, reason string, now time.Time) error {
	if id == "" {
		return core.ErrEmptyEndpointID
	}
	nowUTC := now.UTC()
	safeReason := core.SanitizeUTF8(reason, 4096)
	query := fmt.Sprintf(`
		UPDATE %s
		SET status = 'disabled',
		    disabled_at = ?,
		    disabled_reason = ?,
		    updated_at = ?
		WHERE id = ?
	`, e.store.tableName("webhook_endpoints"))

	res, err := e.store.db.ExecContext(ctx, query, nowUTC, safeReason, nowUTC, id)
	if err != nil {
		return fmt.Errorf("mysql: disable endpoint: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("mysql: disable endpoint rows affected: %w", err)
	}
	if affected == 0 {
		exists, checkErr := e.endpointExists(ctx, id)
		if checkErr != nil {
			return checkErr
		}
		if !exists {
			return core.ErrEndpointNotFound
		}
	}
	return nil
}

func (e *EndpointStore) endpointExists(ctx context.Context, id string) (bool, error) {
	query := fmt.Sprintf(`SELECT 1 FROM %s WHERE id = ? LIMIT 1`, e.store.tableName("webhook_endpoints"))
	var dummy int
	err := e.store.db.QueryRowContext(ctx, query, id).Scan(&dummy)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("mysql: check endpoint exists: %w", err)
	}
	return true, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanEndpoint(s rowScanner) (core.Endpoint, error) {
	var (
		ep                      core.Endpoint
		previousSecretExpiresAt sql.NullTime
		eventTypesRaw           []byte
		status                  string
		circuitState            string
		circuitOpenUntil        sql.NullTime
		disabledAt              sql.NullTime
		metadataRaw             []byte
		createdAt               time.Time
		updatedAt               time.Time
	)

	err := s.Scan(
		&ep.ID,
		&ep.URL,
		&ep.Secret,
		&ep.PreviousSecret,
		&previousSecretExpiresAt,
		&eventTypesRaw,
		&status,
		&ep.ConsecutiveFailures,
		&circuitState,
		&circuitOpenUntil,
		&disabledAt,
		&ep.DisabledReason,
		&metadataRaw,
		&createdAt,
		&updatedAt,
	)
	if err != nil {
		return core.Endpoint{}, err
	}

	ep.Status = core.EndpointStatus(status)
	ep.CircuitState = core.CircuitState(circuitState)
	ep.CreatedAt = createdAt.UTC()
	ep.UpdatedAt = updatedAt.UTC()

	if previousSecretExpiresAt.Valid {
		t := previousSecretExpiresAt.Time.UTC()
		ep.PreviousSecretExpiresAt = &t
	}
	if circuitOpenUntil.Valid {
		t := circuitOpenUntil.Time.UTC()
		ep.CircuitOpenUntil = &t
	}
	if disabledAt.Valid {
		t := disabledAt.Time.UTC()
		ep.DisabledAt = &t
	}
	if len(eventTypesRaw) > 0 && string(eventTypesRaw) != "null" {
		if err := json.Unmarshal(eventTypesRaw, &ep.EventTypes); err != nil {
			return core.Endpoint{}, fmt.Errorf("unmarshal event types: %w", err)
		}
	}
	if len(metadataRaw) > 0 && string(metadataRaw) != "null" {
		if err := json.Unmarshal(metadataRaw, &ep.Metadata); err != nil {
			return core.Endpoint{}, fmt.Errorf("unmarshal metadata: %w", err)
		}
	}
	return ep, nil
}

func marshalStringSlice(items []string) ([]byte, error) {
	if len(items) == 0 {
		return []byte("[]"), nil
	}
	return json.Marshal(items)
}

func marshalStringMap(m map[string]string) ([]byte, error) {
	if len(m) == 0 {
		return []byte("{}"), nil
	}
	return json.Marshal(m)
}

func nullableTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UTC()
}
