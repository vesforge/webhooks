package mysql

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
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
	if err := core.ValidateEndpoint(ep); err != nil {
		return err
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
		createdAt = time.Now().UTC().Truncate(time.Microsecond)
	} else {
		createdAt = createdAt.UTC().Truncate(time.Microsecond)
	}
	updatedAt := ep.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = createdAt
	} else {
		updatedAt = updatedAt.UTC().Truncate(time.Microsecond)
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
		INSERT INTO %s (
			id, url, secret, previous_secret, previous_secret_expires_at,
			event_types, status, consecutive_failures, circuit_state, circuit_open_until,
			disabled_at, disabled_reason, metadata, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, e.store.tableName("webhook_endpoints"))

	_, err = e.store.txOrDB(ctx).ExecContext(ctx, query,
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
		if isDuplicateKeyError(err) {
			return core.ErrEndpointAlreadyExists
		}
		return fmt.Errorf("mysql: create endpoint: %w", err)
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

// UpdateEndpoint updates mutable configuration fields (URL, EventTypes, Metadata, UpdatedAt) of an existing endpoint.
func (e *EndpointStore) UpdateEndpoint(ctx context.Context, ep core.Endpoint) error {
	if err := core.ValidateEndpoint(ep); err != nil {
		return err
	}
	updatedAt := ep.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC().Truncate(time.Microsecond)
	} else {
		updatedAt = updatedAt.UTC().Truncate(time.Microsecond)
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
		UPDATE %s
		SET url = ?,
		    event_types = ?,
		    metadata = ?,
		    updated_at = ?
		WHERE id = ?
	`, e.store.tableName("webhook_endpoints"))

	res, err := e.store.txOrDB(ctx).ExecContext(ctx, query, ep.URL, eventTypesJSON, metadataJSON, updatedAt, ep.ID)
	if err != nil {
		return fmt.Errorf("mysql: update endpoint: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("mysql: update endpoint rows affected: %w", err)
	}
	if affected == 0 {
		exists, checkErr := e.endpointExists(ctx, ep.ID)
		if checkErr != nil {
			return checkErr
		}
		if !exists {
			return core.ErrEndpointNotFound
		}
	}
	return nil
}

// RotateEndpointSecret promotes the current secret to previous_secret with previousExpiresAt
// and installs newSecret as the active secret atomically.
func (e *EndpointStore) RotateEndpointSecret(ctx context.Context, id, newSecret string, previousExpiresAt, now time.Time) (core.Endpoint, error) {
	if id == "" {
		return core.Endpoint{}, core.ErrEmptyEndpointID
	}
	if err := core.ValidateSecret(newSecret); err != nil {
		return core.Endpoint{}, err
	}
	updatedAt := now
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC().Truncate(time.Microsecond)
	} else {
		updatedAt = updatedAt.UTC().Truncate(time.Microsecond)
	}
	var prevExp *time.Time
	if !previousExpiresAt.IsZero() {
		t := previousExpiresAt.UTC().Truncate(time.Microsecond)
		prevExp = &t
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
		SET previous_secret = ?,
		    previous_secret_expires_at = ?,
		    secret = ?,
		    updated_at = ?
		WHERE id = ?
	`, table)

	var updated core.Endpoint
	run := func(exec core.DBTX) error {
		ep, err := scanEndpoint(exec.QueryRowContext(ctx, selectQuery, id))
		if errors.Is(err, sql.ErrNoRows) {
			return core.ErrEndpointNotFound
		}
		if err != nil {
			return fmt.Errorf("mysql: lock endpoint for secret rotation: %w", err)
		}
		ep.PreviousSecret = ep.Secret
		ep.PreviousSecretExpiresAt = prevExp
		ep.Secret = newSecret
		ep.UpdatedAt = updatedAt
		if _, err := exec.ExecContext(ctx, updateQuery, ep.PreviousSecret, nullableTime(prevExp), newSecret, updatedAt, id); err != nil {
			return fmt.Errorf("mysql: rotate endpoint secret: %w", err)
		}
		updated = ep
		return nil
	}

	if tx := e.store.txOrNil(ctx); tx != nil {
		if err := run(tx); err != nil {
			return core.Endpoint{}, err
		}
		return updated, nil
	}

	err := e.store.retryDeadlock(ctx, func() error {
		tx, err := e.store.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("mysql: begin rotate secret tx: %w", err)
		}
		defer func() { _ = tx.Rollback() }()
		if err := run(tx); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("mysql: commit rotate secret tx: %w", err)
		}
		return nil
	})
	if err != nil {
		return core.Endpoint{}, err
	}
	return updated, nil
}

// DeleteEndpoint deletes an endpoint by ID, returning core.ErrEndpointNotFound if missing.
func (e *EndpointStore) DeleteEndpoint(ctx context.Context, id string) error {
	if id == "" {
		return core.ErrEmptyEndpointID
	}

	query := fmt.Sprintf(`DELETE FROM %s WHERE id = ?`, e.store.tableName("webhook_endpoints"))
	res, err := e.store.txOrDB(ctx).ExecContext(ctx, query, id)
	if err != nil {
		return fmt.Errorf("mysql: delete endpoint: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("mysql: delete endpoint rows affected: %w", err)
	}
	if affected == 0 {
		return core.ErrEndpointNotFound
	}
	return nil
}

// ListEndpointsForEvent returns active endpoints subscribed to eventType (or all events) sorted by ID.
func (e *EndpointStore) ListEndpointsForEvent(ctx context.Context, eventType string) ([]core.Endpoint, error) {
	query := fmt.Sprintf(`
		SELECT id, url, secret, previous_secret, previous_secret_expires_at,
		       event_types, status, consecutive_failures, circuit_state, circuit_open_until,
		       disabled_at, disabled_reason, metadata, created_at, updated_at
		FROM %s
		WHERE status = 'active'
		  AND (JSON_LENGTH(event_types) = 0 OR JSON_CONTAINS(event_types, JSON_QUOTE(?)))
		ORDER BY id ASC
	`, e.store.tableName("webhook_endpoints"))

	rows, err := e.store.txOrDB(ctx).QueryContext(ctx, query, eventType)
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
		matched = append(matched, ep)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("mysql: iterate endpoints: %w", err)
	}
	return matched, nil
}

// ListEndpoints returns endpoints matching filter ordered by ID.
func (e *EndpointStore) ListEndpoints(ctx context.Context, filter core.EndpointFilter) ([]core.Endpoint, error) {
	var (
		clauses []string
		args    []any
	)
	if filter.Status != "" {
		clauses = append(clauses, "status = ?")
		args = append(args, string(filter.Status))
	}
	if filter.EventType != "" {
		clauses = append(clauses, "(JSON_LENGTH(event_types) = 0 OR JSON_CONTAINS(event_types, JSON_QUOTE(?)))")
		args = append(args, filter.EventType)
	}

	var b strings.Builder
	fmt.Fprintf(&b, `
		SELECT id, url, secret, previous_secret, previous_secret_expires_at,
		       event_types, status, consecutive_failures, circuit_state, circuit_open_until,
		       disabled_at, disabled_reason, metadata, created_at, updated_at
		FROM %s
	`, e.store.tableName("webhook_endpoints"))
	if len(clauses) > 0 {
		b.WriteString(" WHERE ")
		b.WriteString(strings.Join(clauses, " AND "))
	}
	b.WriteString(" ORDER BY id ASC")
	if filter.Limit > 0 {
		b.WriteString(" LIMIT ?")
		args = append(args, filter.Limit)
		if filter.Offset > 0 {
			b.WriteString(" OFFSET ?")
			args = append(args, filter.Offset)
		}
	} else if filter.Offset > 0 {
		b.WriteString(" LIMIT 18446744073709551615 OFFSET ?")
		args = append(args, filter.Offset)
	}

	rows, err := e.store.txOrDB(ctx).QueryContext(ctx, b.String(), args...)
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
		matched = append(matched, ep)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("mysql: iterate endpoints: %w", err)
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

	res, err := e.store.txOrDB(ctx).ExecContext(ctx, query, now.UTC().Truncate(time.Microsecond), id)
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

// RecordEndpointFailure atomically increments consecutive failures and applies policy.
// A failure in half_open state always re-opens the circuit when policy.FailureThreshold > 0.
func (e *EndpointStore) RecordEndpointFailure(ctx context.Context, id string, policy core.FailurePolicy, now time.Time) (core.Endpoint, error) {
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

	policy.DisableReason = core.SanitizeUTF8(policy.DisableReason, 4096)

	applyFailure := func(exec core.DBTX) (core.Endpoint, error) {
		ep, err := scanEndpoint(exec.QueryRowContext(ctx, selectQuery, id))
		if errors.Is(err, sql.ErrNoRows) {
			return core.Endpoint{}, core.ErrEndpointNotFound
		}
		if err != nil {
			return core.Endpoint{}, fmt.Errorf("mysql: lock endpoint for failure: %w", err)
		}

		tr := policy.Apply(ep, now.UTC().Truncate(time.Microsecond))
		if tr.Endpoint.CircuitOpenUntil != nil {
			t := tr.Endpoint.CircuitOpenUntil.UTC().Truncate(time.Microsecond)
			tr.Endpoint.CircuitOpenUntil = &t
		}
		if _, err := exec.ExecContext(ctx, updateQuery,
			string(tr.Endpoint.Status),
			tr.Endpoint.ConsecutiveFailures,
			string(tr.Endpoint.CircuitState),
			nullableTime(tr.Endpoint.CircuitOpenUntil),
			nullableTime(tr.Endpoint.DisabledAt),
			tr.Endpoint.DisabledReason,
			tr.Endpoint.UpdatedAt.UTC().Truncate(time.Microsecond),
			id,
		); err != nil {
			return core.Endpoint{}, fmt.Errorf("mysql: update endpoint failure: %w", err)
		}
		return tr.Endpoint, nil
	}

	if tx := e.store.txOrNil(ctx); tx != nil {
		return applyFailure(tx)
	}

	var updated core.Endpoint
	err := e.store.retryDeadlock(ctx, func() error {
		tx, err := e.store.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("mysql: begin endpoint failure tx: %w", err)
		}
		defer func() { _ = tx.Rollback() }()

		ep, err := applyFailure(tx)
		if err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("mysql: commit endpoint failure tx: %w", err)
		}
		updated = ep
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
	if probeLease <= 0 {
		return false, core.ErrInvalidLeaseDuration
	}

	nowUTC := now.UTC().Truncate(time.Microsecond)
	leaseUntil := now.UTC().Add(probeLease).Truncate(time.Microsecond)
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

	res, err := e.store.txOrDB(ctx).ExecContext(ctx, query, leaseUntil, nowUTC, id, nowUTC)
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

	res, err := e.store.txOrDB(ctx).ExecContext(ctx, query, now.UTC().Truncate(time.Microsecond), id)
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
	nowUTC := now.UTC().Truncate(time.Microsecond)
	safeReason := core.SanitizeUTF8(reason, 4096)
	query := fmt.Sprintf(`
		UPDATE %s
		SET status = 'disabled',
		    disabled_at = ?,
		    disabled_reason = ?,
		    updated_at = ?
		WHERE id = ?
	`, e.store.tableName("webhook_endpoints"))

	res, err := e.store.txOrDB(ctx).ExecContext(ctx, query, nowUTC, safeReason, nowUTC, id)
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
	err := e.store.txOrDB(ctx).QueryRowContext(ctx, query, id).Scan(&dummy)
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
	return t.UTC().Truncate(time.Microsecond)
}
