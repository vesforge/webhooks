package postgres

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

// EndpointStore implements core.EndpointStore for PostgreSQL.
type EndpointStore struct {
	store *Store
}

// CreateEndpoint persists a new webhook endpoint, returning core.ErrEndpointAlreadyExists
// if an endpoint with the same ID already exists.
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
	createdAt := ep.CreatedAt.UTC()
	if ep.CreatedAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	updatedAt := ep.UpdatedAt.UTC()
	if ep.UpdatedAt.IsZero() {
		updatedAt = createdAt
	}

	eventTypesJSON, err := marshalStringSlice(ep.EventTypes)
	if err != nil {
		return fmt.Errorf("postgres: marshal event types: %w", err)
	}
	metadataJSON, err := marshalStringMap(ep.Metadata)
	if err != nil {
		return fmt.Errorf("postgres: marshal metadata: %w", err)
	}

	var prevExpiresAt any
	if ep.PreviousSecretExpiresAt != nil {
		prevExpiresAt = ep.PreviousSecretExpiresAt.UTC()
	}
	var circuitOpenUntil any
	if ep.CircuitOpenUntil != nil {
		circuitOpenUntil = ep.CircuitOpenUntil.UTC()
	}
	var disabledAt any
	if ep.DisabledAt != nil {
		disabledAt = ep.DisabledAt.UTC()
	}

	query := fmt.Sprintf(`
		INSERT INTO %s (
			id, url, secret, previous_secret, previous_secret_expires_at,
			event_types, status, consecutive_failures, circuit_state,
			circuit_open_until, disabled_at, disabled_reason, metadata,
			created_at, updated_at
		) VALUES (
			$1, $2, $3, $4, $5,
			$6::jsonb, $7, $8, $9,
			$10, $11, $12, $13::jsonb,
			$14, $15
		)
		ON CONFLICT (id) DO NOTHING
	`, e.store.tableName("webhook_endpoints"))

	res, err := e.store.txOrDB(ctx).ExecContext(ctx, query,
		ep.ID,
		ep.URL,
		ep.Secret,
		ep.PreviousSecret,
		prevExpiresAt,
		eventTypesJSON,
		string(status),
		ep.ConsecutiveFailures,
		string(circuitState),
		circuitOpenUntil,
		disabledAt,
		core.SanitizeUTF8(ep.DisabledReason, 4096),
		metadataJSON,
		createdAt,
		updatedAt,
	)
	if err != nil {
		return fmt.Errorf("postgres: create endpoint: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("postgres: create endpoint rows affected: %w", err)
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
		       event_types, status, consecutive_failures, circuit_state,
		       circuit_open_until, disabled_at, disabled_reason, metadata,
		       created_at, updated_at
		FROM %s
		WHERE id = $1
	`, e.store.tableName("webhook_endpoints"))

	row := e.store.txOrDB(ctx).QueryRowContext(ctx, query, id)
	ep, err := scanEndpointRow(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return core.Endpoint{}, core.ErrEndpointNotFound
		}
		return core.Endpoint{}, fmt.Errorf("postgres: get endpoint: %w", err)
	}
	return ep, nil
}

// ListEndpointsForEvent returns active endpoints subscribed to eventType (or all events) ordered by ID.
func (e *EndpointStore) ListEndpointsForEvent(ctx context.Context, eventType string) ([]core.Endpoint, error) {
	eventJSON, err := json.Marshal([]string{eventType})
	if err != nil {
		return nil, fmt.Errorf("postgres: marshal event type filter: %w", err)
	}

	query := fmt.Sprintf(`
		SELECT id, url, secret, previous_secret, previous_secret_expires_at,
		       event_types, status, consecutive_failures, circuit_state,
		       circuit_open_until, disabled_at, disabled_reason, metadata,
		       created_at, updated_at
		FROM %s
		WHERE status = 'active'
		  AND (jsonb_array_length(event_types) = 0 OR event_types @> $1::jsonb)
		ORDER BY id ASC
	`, e.store.tableName("webhook_endpoints"))

	rows, err := e.store.txOrDB(ctx).QueryContext(ctx, query, eventJSON)
	if err != nil {
		return nil, fmt.Errorf("postgres: list endpoints for event: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var endpoints []core.Endpoint
	for rows.Next() {
		ep, scanErr := scanEndpointRow(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("postgres: scan endpoint: %w", scanErr)
		}
		endpoints = append(endpoints, ep)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: iterate endpoints: %w", err)
	}
	return endpoints, nil
}

// ListEndpoints returns endpoints matching filter ordered by ID.
func (e *EndpointStore) ListEndpoints(ctx context.Context, filter core.EndpointFilter) ([]core.Endpoint, error) {
	var (
		clauses []string
		args    []any
	)
	if filter.Status != "" {
		args = append(args, string(filter.Status))
		clauses = append(clauses, fmt.Sprintf("status = $%d", len(args)))
	}
	if filter.EventType != "" {
		eventJSON, err := json.Marshal([]string{filter.EventType})
		if err != nil {
			return nil, fmt.Errorf("postgres: marshal event type filter: %w", err)
		}
		args = append(args, eventJSON)
		clauses = append(clauses, fmt.Sprintf("(jsonb_array_length(event_types) = 0 OR event_types @> $%d::jsonb)", len(args)))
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
		SELECT id, url, secret, previous_secret, previous_secret_expires_at,
		       event_types, status, consecutive_failures, circuit_state,
		       circuit_open_until, disabled_at, disabled_reason, metadata,
		       created_at, updated_at
		FROM %s
		%s
		ORDER BY id ASC
		%s %s
	`, e.store.tableName("webhook_endpoints"), whereClause, limitClause, offsetClause)

	rows, err := e.store.txOrDB(ctx).QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("postgres: list endpoints: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var endpoints []core.Endpoint
	for rows.Next() {
		ep, scanErr := scanEndpointRow(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("postgres: scan endpoint: %w", scanErr)
		}
		endpoints = append(endpoints, ep)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("postgres: iterate endpoints: %w", err)
	}
	return endpoints, nil
}

// RecordEndpointSuccess atomically resets consecutive failures and closes the circuit breaker.
func (e *EndpointStore) RecordEndpointSuccess(ctx context.Context, id string, now time.Time) error {
	if id == "" {
		return core.ErrEmptyEndpointID
	}
	query := fmt.Sprintf(`
		UPDATE %s
		SET consecutive_failures = 0,
		    circuit_state = 'closed',
		    circuit_open_until = NULL,
		    updated_at = $2
		WHERE id = $1
	`, e.store.tableName("webhook_endpoints"))

	res, err := e.store.txOrDB(ctx).ExecContext(ctx, query, id, now.UTC())
	if err != nil {
		return fmt.Errorf("postgres: record endpoint success: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("postgres: record endpoint success rows affected: %w", err)
	}
	if affected == 0 {
		return core.ErrEndpointNotFound
	}
	return nil
}

// UpdateEndpoint updates mutable configuration fields (URL, EventTypes, Metadata, UpdatedAt) of an existing endpoint.
func (e *EndpointStore) UpdateEndpoint(ctx context.Context, ep core.Endpoint) error {
	if err := core.ValidateEndpoint(ep); err != nil {
		return err
	}
	updatedAt := ep.UpdatedAt.UTC()
	if ep.UpdatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}

	eventTypesJSON, err := marshalStringSlice(ep.EventTypes)
	if err != nil {
		return fmt.Errorf("postgres: marshal event types: %w", err)
	}
	metadataJSON, err := marshalStringMap(ep.Metadata)
	if err != nil {
		return fmt.Errorf("postgres: marshal metadata: %w", err)
	}

	query := fmt.Sprintf(`
		UPDATE %s
		SET url = $2,
		    event_types = $3::jsonb,
		    metadata = $4::jsonb,
		    updated_at = $5
		WHERE id = $1
	`, e.store.tableName("webhook_endpoints"))

	res, err := e.store.txOrDB(ctx).ExecContext(ctx, query, ep.ID, ep.URL, eventTypesJSON, metadataJSON, updatedAt)
	if err != nil {
		return fmt.Errorf("postgres: update endpoint: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("postgres: update endpoint rows affected: %w", err)
	}
	if affected == 0 {
		return core.ErrEndpointNotFound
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
	updatedAt := now.UTC()
	if now.IsZero() {
		updatedAt = time.Now().UTC()
	}
	var prevExpiresAt any
	if !previousExpiresAt.IsZero() {
		prevExpiresAt = previousExpiresAt.UTC()
	}

	query := fmt.Sprintf(`
		UPDATE %s
		SET previous_secret = secret,
		    previous_secret_expires_at = $3,
		    secret = $2,
		    updated_at = $4
		WHERE id = $1
		RETURNING id, url, secret, previous_secret, previous_secret_expires_at,
		          event_types, status, consecutive_failures, circuit_state,
		          circuit_open_until, disabled_at, disabled_reason, metadata,
		          created_at, updated_at
	`, e.store.tableName("webhook_endpoints"))

	row := e.store.txOrDB(ctx).QueryRowContext(ctx, query, id, newSecret, prevExpiresAt, updatedAt)
	ep, err := scanEndpointRow(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return core.Endpoint{}, core.ErrEndpointNotFound
		}
		return core.Endpoint{}, fmt.Errorf("postgres: rotate endpoint secret: %w", err)
	}
	return ep, nil
}

// DeleteEndpoint deletes an endpoint by ID, returning core.ErrEndpointNotFound if missing.
func (e *EndpointStore) DeleteEndpoint(ctx context.Context, id string) error {
	if id == "" {
		return core.ErrEmptyEndpointID
	}

	query := fmt.Sprintf(`DELETE FROM %s WHERE id = $1`, e.store.tableName("webhook_endpoints"))
	res, err := e.store.txOrDB(ctx).ExecContext(ctx, query, id)
	if err != nil {
		return fmt.Errorf("postgres: delete endpoint: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("postgres: delete endpoint rows affected: %w", err)
	}
	if affected == 0 {
		return core.ErrEndpointNotFound
	}
	return nil
}

// RecordEndpointFailure atomically increments consecutive failures and applies policy
// in a single UPDATE ... RETURNING statement. A failure in half_open state always
// re-opens the circuit when policy.FailureThreshold > 0.
func (e *EndpointStore) RecordEndpointFailure(ctx context.Context, id string, policy core.FailurePolicy, now time.Time) (core.Endpoint, error) {
	if id == "" {
		return core.Endpoint{}, core.ErrEmptyEndpointID
	}
	nowUTC := now.UTC()
	openUntil := nowUTC.Add(policy.Cooldown)
	safeReason := core.SanitizeUTF8(policy.DisableReason, 4096)

	query := fmt.Sprintf(`
		UPDATE %s
		SET consecutive_failures = consecutive_failures + 1,
		    circuit_state = CASE
		        WHEN $2 > 0 AND (circuit_state = 'half_open' OR consecutive_failures + 1 >= $2) THEN 'open'
		        ELSE circuit_state
		    END,
		    circuit_open_until = CASE
		        WHEN $2 > 0 AND (circuit_state = 'half_open' OR consecutive_failures + 1 >= $2) THEN $3
		        ELSE circuit_open_until
		    END,
		    status = CASE
		        WHEN status <> 'disabled' AND $4 > 0 AND consecutive_failures + 1 >= $4 THEN 'disabled'
		        ELSE status
		    END,
		    disabled_at = CASE
		        WHEN status <> 'disabled' AND $4 > 0 AND consecutive_failures + 1 >= $4 THEN $6
		        ELSE disabled_at
		    END,
		    disabled_reason = CASE
		        WHEN status <> 'disabled' AND $4 > 0 AND consecutive_failures + 1 >= $4 THEN $5
		        ELSE disabled_reason
		    END,
		    updated_at = $6
		WHERE id = $1
		RETURNING id, url, secret, previous_secret, previous_secret_expires_at,
		          event_types, status, consecutive_failures, circuit_state,
		          circuit_open_until, disabled_at, disabled_reason, metadata,
		          created_at, updated_at
	`, e.store.tableName("webhook_endpoints"))

	row := e.store.txOrDB(ctx).QueryRowContext(ctx, query, id, policy.FailureThreshold, openUntil, policy.AutoDisableThreshold, safeReason, nowUTC)
	ep, err := scanEndpointRow(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return core.Endpoint{}, core.ErrEndpointNotFound
		}
		return core.Endpoint{}, fmt.Errorf("postgres: record endpoint failure: %w", err)
	}
	return ep, nil
}

// TryAcquireHalfOpenProbe atomically transitions an active open circuit (or an expired half_open
// probe lease) to half_open, returning true only for the single worker that wins the probe lease.
func (e *EndpointStore) TryAcquireHalfOpenProbe(ctx context.Context, id string, now time.Time, probeLease time.Duration) (bool, error) {
	if id == "" {
		return false, core.ErrEmptyEndpointID
	}
	if probeLease <= 0 {
		return false, core.ErrInvalidLeaseDuration
	}
	nowUTC := now.UTC().Truncate(time.Microsecond)
	probeUntil := now.UTC().Add(probeLease).Truncate(time.Microsecond)

	query := fmt.Sprintf(`
		UPDATE %s
		SET circuit_state = 'half_open',
		    circuit_open_until = $2,
		    updated_at = $1
		WHERE id = $3
		  AND status = 'active'
		  AND (circuit_state = 'open' OR circuit_state = 'half_open')
		  AND (circuit_open_until IS NULL OR circuit_open_until <= $1)
	`, e.store.tableName("webhook_endpoints"))

	res, err := e.store.txOrDB(ctx).ExecContext(ctx, query, nowUTC, probeUntil, id)
	if err != nil {
		return false, fmt.Errorf("postgres: try acquire half-open probe: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("postgres: half-open probe rows affected: %w", err)
	}
	return affected == 1, nil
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
		    updated_at = $2
		WHERE id = $1
	`, e.store.tableName("webhook_endpoints"))

	res, err := e.store.txOrDB(ctx).ExecContext(ctx, query, id, now.UTC())
	if err != nil {
		return fmt.Errorf("postgres: enable endpoint: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("postgres: enable endpoint rows affected: %w", err)
	}
	if affected == 0 {
		return core.ErrEndpointNotFound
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
		    disabled_at = $2,
		    disabled_reason = $3,
		    updated_at = $2
		WHERE id = $1
	`, e.store.tableName("webhook_endpoints"))

	res, err := e.store.txOrDB(ctx).ExecContext(ctx, query, id, nowUTC, safeReason)
	if err != nil {
		return fmt.Errorf("postgres: disable endpoint: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("postgres: disable endpoint rows affected: %w", err)
	}
	if affected == 0 {
		return core.ErrEndpointNotFound
	}
	return nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanEndpointRow(scanner rowScanner) (core.Endpoint, error) {
	var (
		ep            core.Endpoint
		prevExpiresAt sql.NullTime
		eventTypesRaw []byte
		status        string
		circuitState  string
		circuitUntil  sql.NullTime
		disabledAt    sql.NullTime
		metadataRaw   []byte
	)
	err := scanner.Scan(
		&ep.ID,
		&ep.URL,
		&ep.Secret,
		&ep.PreviousSecret,
		&prevExpiresAt,
		&eventTypesRaw,
		&status,
		&ep.ConsecutiveFailures,
		&circuitState,
		&circuitUntil,
		&disabledAt,
		&ep.DisabledReason,
		&metadataRaw,
		&ep.CreatedAt,
		&ep.UpdatedAt,
	)
	if err != nil {
		return core.Endpoint{}, err
	}

	ep.Status = core.EndpointStatus(status)
	ep.CircuitState = core.CircuitState(circuitState)
	if prevExpiresAt.Valid {
		t := prevExpiresAt.Time.UTC()
		ep.PreviousSecretExpiresAt = &t
	}
	if circuitUntil.Valid {
		t := circuitUntil.Time.UTC()
		ep.CircuitOpenUntil = &t
	}
	if disabledAt.Valid {
		t := disabledAt.Time.UTC()
		ep.DisabledAt = &t
	}
	if len(eventTypesRaw) > 0 {
		if err := json.Unmarshal(eventTypesRaw, &ep.EventTypes); err != nil {
			return core.Endpoint{}, fmt.Errorf("unmarshal event types: %w", err)
		}
	}
	if len(metadataRaw) > 0 {
		if err := json.Unmarshal(metadataRaw, &ep.Metadata); err != nil {
			return core.Endpoint{}, fmt.Errorf("unmarshal metadata: %w", err)
		}
	}
	ep.CreatedAt = ep.CreatedAt.UTC()
	ep.UpdatedAt = ep.UpdatedAt.UTC()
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
