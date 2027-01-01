package mysql

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/vesforge/webhooks/core"
)

type recordedQuery struct {
	query string
	args  []driver.NamedValue
	inTx  bool
}

type mockDBState struct {
	mu      sync.Mutex
	queries []recordedQuery
	execFn  func(query string, args []driver.NamedValue, inTx bool) (driver.Result, error)
	queryFn func(query string, args []driver.NamedValue, inTx bool) (driver.Rows, error)
}

func newMockSQLDB(t *testing.T, state *mockDBState) *sql.DB {
	t.Helper()
	db := sql.OpenDB(&mockConnector{state: state})
	t.Cleanup(func() { _ = db.Close() })
	return db
}

type mockConnector struct {
	state *mockDBState
}

func (c *mockConnector) Connect(context.Context) (driver.Conn, error) {
	return &mockConn{state: c.state}, nil
}

func (c *mockConnector) Driver() driver.Driver { return nil }

type mockConn struct {
	state *mockDBState
	inTx  bool
}

func (c *mockConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *mockConn) Close() error                        { return nil }
func (c *mockConn) Begin() (driver.Tx, error) {
	c.inTx = true
	return &mockTx{conn: c}, nil
}
func (c *mockConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	c.inTx = true
	return &mockTx{conn: c}, nil
}

func (c *mockConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.state.mu.Lock()
	c.state.queries = append(c.state.queries, recordedQuery{query: query, args: args, inTx: c.inTx})
	fn := c.state.execFn
	c.state.mu.Unlock()
	if fn != nil {
		return fn(query, args, c.inTx)
	}
	return driver.RowsAffected(1), nil
}

func (c *mockConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.state.mu.Lock()
	c.state.queries = append(c.state.queries, recordedQuery{query: query, args: args, inTx: c.inTx})
	fn := c.state.queryFn
	c.state.mu.Unlock()
	if fn != nil {
		return fn(query, args, c.inTx)
	}
	return &mockRows{}, nil
}

type mockTx struct {
	conn *mockConn
}

func (t *mockTx) Commit() error   { t.conn.inTx = false; return nil }
func (t *mockTx) Rollback() error { t.conn.inTx = false; return nil }

type mockRows struct {
	cols []string
	data [][]driver.Value
	idx  int
}

func (r *mockRows) Columns() []string { return r.cols }
func (r *mockRows) Close() error      { return nil }
func (r *mockRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.idx])
	r.idx++
	return nil
}

var endpointCols = []string{
	"id", "url", "secret", "previous_secret", "previous_secret_expires_at",
	"event_types", "status", "consecutive_failures", "circuit_state", "circuit_open_until",
	"disabled_at", "disabled_reason", "metadata", "created_at", "updated_at",
}

var deliveryCols = []string{
	"id", "endpoint_id", "event_type", "payload", "headers",
	"status", "attempts", "max_attempts", "available_at",
	"locked_until", "locked_by", "last_error", "created_at", "delivered_at",
}

func TestNewValidationOptionsAndAccessors(t *testing.T) {
	if _, err := New(nil); !errors.Is(err, ErrNilDB) {
		t.Fatalf("expected ErrNilDB, got %v", err)
	}

	db := newMockSQLDB(t, &mockDBState{})
	if _, err := New(db, WithTablePrefix("bad-prefix")); !errors.Is(err, core.ErrInvalidIdentifier) {
		t.Fatalf("expected ErrInvalidIdentifier, got %v", err)
	}

	calledCustomExtractor := false
	store, err := New(db,
		WithTablePrefix("app"),
		WithTxExtractor(func(context.Context) core.DBTX {
			calledCustomExtractor = true
			return nil
		}),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if got := store.tableName("webhook_endpoints"); got != "`app_webhook_endpoints`" {
		t.Fatalf("unexpected tableName: %s", got)
	}
	if _, err := New(db, WithTablePrefix(strings.Repeat("p", core.MaxTablePrefixLength+1))); !errors.Is(err, core.ErrInvalidIdentifier) {
		t.Fatalf("expected ErrInvalidIdentifier for oversized prefix, got %v", err)
	}
	_ = store.txOrDB(context.Background())
	if !calledCustomExtractor {
		t.Fatal("expected custom TxExtractor to be invoked")
	}

	if store.Endpoints() == nil || store.Deliveries() == nil || store.Attempts() == nil || store.Inbound() == nil {
		t.Fatal("expected non-nil store accessors")
	}
	var _ core.Store = store
}

func TestMigrateSplitsStatementsAndAppliesPrefix(t *testing.T) {
	state := &mockDBState{
		queryFn: func(query string, _ []driver.NamedValue, _ bool) (driver.Rows, error) {
			if strings.Contains(query, "GET_LOCK") || strings.Contains(query, "RELEASE_LOCK") {
				return &mockRows{cols: []string{"ok"}, data: [][]driver.Value{{int64(1)}}}, nil
			}
			return &mockRows{}, nil
		},
	}
	db := newMockSQLDB(t, state)
	store, err := New(db, WithTablePrefix("wh_"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if err := store.Migrate(context.Background()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if len(state.queries) != 6 {
		t.Fatalf("expected GET_LOCK + 4 DDL + RELEASE_LOCK statements, got %d", len(state.queries))
	}
	if !strings.Contains(state.queries[0].query, "GET_LOCK") {
		t.Fatalf("expected GET_LOCK first, got: %s", state.queries[0].query)
	}
	if !strings.Contains(state.queries[len(state.queries)-1].query, "RELEASE_LOCK") {
		t.Fatalf("expected RELEASE_LOCK last, got: %s", state.queries[len(state.queries)-1].query)
	}

	wantTables := []string{
		"EXISTS `wh_webhook_endpoints` ",
		"EXISTS `wh_webhook_deliveries` ",
		"EXISTS `wh_webhook_delivery_attempts` ",
		"EXISTS `wh_webhook_inbound_events` ",
	}
	wantIndexes := []string{
		"`idx_wh_webhook_endpoints_",
		"`idx_wh_webhook_deliveries_",
		"`idx_wh_webhook_delivery_attempts_",
		"`idx_wh_webhook_inbound_events_",
	}
	for i := range wantTables {
		q := state.queries[i+1].query
		if !strings.Contains(q, wantTables[i]) {
			t.Fatalf("statement %d missing %q: %s", i, wantTables[i], q)
		}
		if !strings.Contains(q, wantIndexes[i]) {
			t.Fatalf("statement %d missing %q: %s", i, wantIndexes[i], q)
		}
	}

	// Comment-only trailing fragments must not be emitted by splitStatements.
	stmts := splitStatements("CREATE TABLE a (id INT); -- trailing\n# hash\n/* block */")
	if len(stmts) != 1 {
		t.Fatalf("expected 1 statement after skipping trailing comments, got %d: %#v", len(stmts), stmts)
	}
}

func TestEndpointStoreCRUDAndFiltering(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 27, 6, 0, 0, 0, time.UTC)

	t.Run("CreateEndpoint plain INSERT and ErrEndpointAlreadyExists", func(t *testing.T) {
		calls := 0
		state := &mockDBState{
			execFn: func(query string, _ []driver.NamedValue, inTx bool) (driver.Result, error) {
				if strings.Contains(query, "INSERT IGNORE") {
					t.Fatalf("must not use INSERT IGNORE, got: %s", query)
				}
				calls++
				if calls == 1 {
					if !inTx {
						t.Fatal("expected first CreateEndpoint to use core.WithTx transaction")
					}
					return driver.RowsAffected(1), nil
				}
				return nil, errors.New("Error 1062 (23000): Duplicate entry 'ep-1' for key 'PRIMARY'")
			},
		}
		db := newMockSQLDB(t, state)
		store, _ := New(db)
		epStore := store.Endpoints()

		if err := epStore.CreateEndpoint(ctx, core.Endpoint{URL: "https://example.com"}); !errors.Is(err, core.ErrEmptyEndpointID) {
			t.Fatalf("expected ErrEmptyEndpointID, got %v", err)
		}
		if err := epStore.CreateEndpoint(ctx, core.Endpoint{ID: "ep-1"}); !errors.Is(err, core.ErrEmptyURL) {
			t.Fatalf("expected ErrEmptyURL, got %v", err)
		}

		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("BeginTx: %v", err)
		}
		defer func() { _ = tx.Rollback() }()

		ep := core.Endpoint{
			ID:             "ep-1",
			URL:            "https://example.com/wh",
			Secret:         "whsec_abc",
			EventTypes:     []string{"order.paid"},
			DisabledReason: string([]byte{'b', 'a', 'd', 0xff, 0x00, '!'}),
			Metadata:       map[string]string{"env": "prod"},
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		if err := epStore.CreateEndpoint(core.WithTx(ctx, tx), ep); err != nil {
			t.Fatalf("CreateEndpoint: %v", err)
		}
		gotCreateReason := state.queries[0].args[11].Value.(string)
		if !utf8.ValidString(gotCreateReason) || strings.ContainsRune(gotCreateReason, 0) {
			t.Fatalf("CreateEndpoint disabled_reason not sanitized: %q", gotCreateReason)
		}
		if err := epStore.CreateEndpoint(ctx, ep); !errors.Is(err, core.ErrEndpointAlreadyExists) {
			t.Fatalf("expected ErrEndpointAlreadyExists, got %v", err)
		}
	})

	t.Run("GetEndpoint ListEndpointsForEvent ListEndpoints Enable Disable", func(t *testing.T) {
		prevExp := now.Add(time.Hour)
		state := &mockDBState{
			queryFn: func(query string, args []driver.NamedValue, _ bool) (driver.Rows, error) {
				if strings.Contains(query, "WHERE id = ?") && len(args) == 1 && args[0].Value == "missing" {
					return &mockRows{cols: endpointCols}, nil
				}
				if strings.Contains(query, "SELECT 1 FROM") {
					if len(args) == 1 && args[0].Value == "missing" {
						return &mockRows{cols: []string{"1"}}, nil
					}
					return &mockRows{cols: []string{"1"}, data: [][]driver.Value{{int64(1)}}}, nil
				}
				return &mockRows{
					cols: endpointCols,
					data: [][]driver.Value{
						{
							"ep-1", "https://example.com/1", "s1", "s0", prevExp,
							[]byte(`["order.paid"]`), "active", int64(0), "closed", nil,
							nil, "", []byte(`{"tier":"pro"}`), now, now,
						},
						{
							"ep-2", "https://example.com/2", "s2", "", nil,
							[]byte(`[]`), "active", int64(0), "closed", nil,
							nil, "", []byte(`{}`), now, now,
						},
						{
							"ep-3", "https://example.com/3", "s3", "", nil,
							[]byte(`["user.created"]`), "active", int64(0), "closed", nil,
							nil, "", []byte(`{}`), now, now,
						},
					},
				}, nil
			},
			execFn: func(_ string, args []driver.NamedValue, _ bool) (driver.Result, error) {
				if len(args) > 0 && args[len(args)-1].Value == "missing" {
					return driver.RowsAffected(0), nil
				}
				return driver.RowsAffected(1), nil
			},
		}
		db := newMockSQLDB(t, state)
		store, _ := New(db)

		ep, err := store.GetEndpoint(ctx, "ep-1")
		if err != nil {
			t.Fatalf("GetEndpoint: %v", err)
		}
		if ep.ID != "ep-1" || ep.Metadata["tier"] != "pro" || ep.PreviousSecretExpiresAt == nil {
			t.Fatalf("unexpected endpoint: %+v", ep)
		}
		if _, err := store.GetEndpoint(ctx, "missing"); !errors.Is(err, core.ErrEndpointNotFound) {
			t.Fatalf("expected ErrEndpointNotFound, got %v", err)
		}

		if _, err := store.ListEndpointsForEvent(ctx, "order.paid"); err != nil {
			t.Fatalf("ListEndpointsForEvent: %v", err)
		}
		var sawJSONContains bool
		for _, q := range state.queries {
			if strings.Contains(q.query, "JSON_CONTAINS(event_types, JSON_QUOTE(?))") {
				sawJSONContains = true
			}
		}
		if !sawJSONContains {
			t.Fatalf("expected JSON_CONTAINS in ListEndpointsForEvent query")
		}

		filtered, err := store.ListEndpoints(ctx, core.EndpointFilter{
			Status:    core.EndpointActive,
			EventType: "order.paid",
			Offset:    1,
			Limit:     1,
		})
		if err != nil {
			t.Fatalf("ListEndpoints: %v", err)
		}
		if len(filtered) != 3 {
			t.Fatalf("unexpected mock ListEndpoints row count: %+v", filtered)
		}

		if err := store.EnableEndpoint(ctx, "ep-1", now); err != nil {
			t.Fatalf("EnableEndpoint: %v", err)
		}
		if err := store.EnableEndpoint(ctx, "missing", now); !errors.Is(err, core.ErrEndpointNotFound) {
			t.Fatalf("expected ErrEndpointNotFound on EnableEndpoint(missing), got %v", err)
		}
		invalidReason := string([]byte{'m', 'a', 'n', 'u', 'a', 'l', 0xfe, 0x00})
		if err := store.DisableEndpoint(ctx, "ep-1", invalidReason, now); err != nil {
			t.Fatalf("DisableEndpoint: %v", err)
		}
		var gotDisableReason string
		for _, q := range state.queries {
			if strings.Contains(q.query, "SET status = 'disabled'") && q.args[3].Value == "ep-1" {
				gotDisableReason = q.args[1].Value.(string)
			}
		}
		if !utf8.ValidString(gotDisableReason) || strings.ContainsRune(gotDisableReason, 0) {
			t.Fatalf("DisableEndpoint disabled_reason not sanitized: %q", gotDisableReason)
		}
		if err := store.DisableEndpoint(ctx, "missing", "manual", now); !errors.Is(err, core.ErrEndpointNotFound) {
			t.Fatalf("expected ErrEndpointNotFound on DisableEndpoint(missing), got %v", err)
		}
	})
}

func TestEndpointCircuitBreakerAndDeadlockRetry(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 27, 6, 0, 0, 0, time.UTC)

	t.Run("RecordEndpointFailure opens circuit and auto-disables after deadlock retry", func(t *testing.T) {
		selectCalls := 0
		updateCalls := 0
		state := &mockDBState{
			queryFn: func(query string, _ []driver.NamedValue, inTx bool) (driver.Rows, error) {
				if !inTx {
					t.Fatal("expected RecordEndpointFailure SELECT ... FOR UPDATE to run in tx")
				}
				if !strings.Contains(query, "FOR UPDATE") {
					t.Fatalf("expected FOR UPDATE, got: %s", query)
				}
				selectCalls++
				if selectCalls == 1 {
					return nil, errors.New("Error 1213 (40001): Deadlock found when trying to get lock")
				}
				return &mockRows{
					cols: endpointCols,
					data: [][]driver.Value{{
						"ep-cb", "https://example.com/cb", "s", "", nil,
						[]byte(`[]`), "active", int64(2), "closed", nil,
						nil, "", []byte(`{}`), now, now,
					}},
				}, nil
			},
			execFn: func(query string, _ []driver.NamedValue, inTx bool) (driver.Result, error) {
				if !inTx {
					t.Fatal("expected RecordEndpointFailure UPDATE to run in tx")
				}
				if !strings.Contains(query, "UPDATE `webhook_endpoints`") {
					t.Fatalf("unexpected query: %s", query)
				}
				updateCalls++
				if updateCalls == 1 {
					return nil, errors.New("Error 1213: Deadlock found")
				}
				return driver.RowsAffected(1), nil
			},
		}

		db := newMockSQLDB(t, state)
		store, _ := New(db)

		badReason := "too many errors" + string([]byte{0xff, 0x00})
		ep, err := store.RecordEndpointFailure(ctx, "ep-cb", core.FailurePolicy{
			FailureThreshold:     3,
			Cooldown:             time.Minute,
			AutoDisableThreshold: 3,
			DisableReason:        badReason,
		}, now)
		if err != nil {
			t.Fatalf("RecordEndpointFailure: %v", err)
		}
		if selectCalls != 3 || updateCalls != 2 {
			t.Fatalf("expected 3 selects and 2 updates after retries, got selects=%d updates=%d", selectCalls, updateCalls)
		}
		if !utf8.ValidString(ep.DisabledReason) || strings.ContainsRune(ep.DisabledReason, 0) {
			t.Fatalf("RecordEndpointFailure disabled_reason not sanitized: %q", ep.DisabledReason)
		}
		if ep.ConsecutiveFailures != 3 || ep.CircuitState != core.CircuitOpen || ep.Status != core.EndpointDisabled || !strings.HasPrefix(ep.DisabledReason, "too many errors") {
			t.Fatalf("unexpected endpoint transition: %+v", ep)
		}
	})

	t.Run("RecordEndpointFailure returns ErrDeadlockRetryExhausted when exhausted", func(t *testing.T) {
		selectCalls := 0
		state := &mockDBState{
			queryFn: func(_ string, _ []driver.NamedValue, _ bool) (driver.Rows, error) {
				selectCalls++
				return nil, errors.New("Error 1213 (40001): Deadlock found")
			},
		}

		db := newMockSQLDB(t, state)
		store, _ := New(db)

		_, err := store.RecordEndpointFailure(ctx, "ep-cb", core.FailurePolicy{FailureThreshold: 3, Cooldown: time.Minute}, now)
		if !errors.Is(err, core.ErrDeadlockRetryExhausted) {
			t.Fatalf("expected ErrDeadlockRetryExhausted, got %v", err)
		}
		if selectCalls != maxDeadlockAttempts {
			t.Fatalf("expected %d attempts, got %d", maxDeadlockAttempts, selectCalls)
		}
	})

	t.Run("RecordEndpointFailure returns ErrEndpointNotFound without retrying", func(t *testing.T) {
		selectCalls := 0
		state := &mockDBState{
			queryFn: func(_ string, _ []driver.NamedValue, _ bool) (driver.Rows, error) {
				selectCalls++
				return &mockRows{cols: endpointCols}, nil
			},
		}
		db := newMockSQLDB(t, state)
		store, _ := New(db)

		_, err := store.RecordEndpointFailure(ctx, "missing", core.FailurePolicy{FailureThreshold: 3, Cooldown: time.Minute}, now)
		if !errors.Is(err, core.ErrEndpointNotFound) {
			t.Fatalf("expected ErrEndpointNotFound, got %v", err)
		}
		if selectCalls != 1 {
			t.Fatalf("expected 1 select, got %d", selectCalls)
		}
	})

	t.Run("RecordEndpointSuccess and TryAcquireHalfOpenProbe", func(t *testing.T) {
		probeCalls := 0
		state := &mockDBState{
			execFn: func(query string, args []driver.NamedValue, _ bool) (driver.Result, error) {
				if strings.Contains(query, "circuit_state = 'half_open'") {
					norm := strings.Join(strings.Fields(query), " ")
					if !strings.Contains(norm, "AND status = 'active' AND (circuit_state = 'open' OR circuit_state = 'half_open') AND (circuit_open_until IS NULL OR circuit_open_until <= ?)") {
						t.Fatalf("TryAcquireHalfOpenProbe missing expired half_open reclaim predicate: %s", norm)
					}
					probeCalls++
					if probeCalls == 1 || probeCalls == 3 {
						return driver.RowsAffected(1), nil
					}
					return driver.RowsAffected(0), nil
				}
				if len(args) > 1 && args[1].Value == "missing" {
					return driver.RowsAffected(0), nil
				}
				return driver.RowsAffected(1), nil
			},
			queryFn: func(query string, _ []driver.NamedValue, _ bool) (driver.Rows, error) {
				if strings.Contains(query, "SELECT 1 FROM") {
					return &mockRows{cols: []string{"1"}}, nil
				}
				return &mockRows{}, nil
			},
		}
		db := newMockSQLDB(t, state)
		store, _ := New(db)

		if err := store.RecordEndpointSuccess(ctx, "ep-cb", now); err != nil {
			t.Fatalf("RecordEndpointSuccess: %v", err)
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("BeginTx: %v", err)
		}
		defer func() { _ = tx.Rollback() }()
		state.mu.Lock()
		beforeLen := len(state.queries)
		state.mu.Unlock()
		if err := store.RecordEndpointSuccess(core.WithTx(ctx, tx), "ep-cb", now); err != nil {
			t.Fatalf("RecordEndpointSuccess in tx: %v", err)
		}
		state.mu.Lock()
		lastInTx := state.queries[beforeLen].inTx
		state.mu.Unlock()
		if !lastInTx {
			t.Fatal("expected RecordEndpointSuccess to run inside core.WithTx transaction")
		}
		if err := store.RecordEndpointSuccess(ctx, "missing", now); !errors.Is(err, core.ErrEndpointNotFound) {
			t.Fatalf("expected ErrEndpointNotFound, got %v", err)
		}

		acquired, err := store.TryAcquireHalfOpenProbe(ctx, "ep-cb", now, 30*time.Second)
		if err != nil || !acquired {
			t.Fatalf("first TryAcquireHalfOpenProbe = (%v, %v), want (true, nil)", acquired, err)
		}
		acquired, err = store.TryAcquireHalfOpenProbe(ctx, "ep-cb", now, 30*time.Second)
		if err != nil || acquired {
			t.Fatalf("second TryAcquireHalfOpenProbe = (%v, %v), want (false, nil)", acquired, err)
		}
		// Expired half_open probe lease can be reclaimed once probeLease elapses.
		acquired, err = store.TryAcquireHalfOpenProbe(ctx, "ep-cb", now.Add(31*time.Second), 30*time.Second)
		if err != nil || !acquired {
			t.Fatalf("reclaim TryAcquireHalfOpenProbe = (%v, %v), want (true, nil)", acquired, err)
		}
	})
}

func TestDeliveryStoreLifecycleAndTwoStepPrune(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 27, 6, 0, 0, 0, time.UTC)

	state := &mockDBState{
		queryFn: func(query string, args []driver.NamedValue, inTx bool) (driver.Rows, error) {
			switch {
			case strings.Contains(query, "WHERE status = 'delivered' AND delivered_at < ?"):
				return &mockRows{
					cols: []string{"id"},
					data: [][]driver.Value{{"del-10"}, {"del-11"}},
				}, nil
			case strings.Contains(query, "WHERE status = 'dead'"):
				if !inTx {
					t.Fatal("expected ReplayDeadByEndpoint SELECT to run inside tx")
				}
				return &mockRows{
					cols: []string{"id"},
					data: [][]driver.Value{{"del-20"}},
				}, nil
			case strings.Contains(query, "FOR UPDATE SKIP LOCKED"):
				if !inTx {
					t.Fatal("expected ClaimBatch SELECT to run inside tx")
				}
				if strings.Contains(query, "WHERE status = 'processing'") {
					return &mockRows{cols: deliveryCols}, nil
				}
				return &mockRows{
					cols: deliveryCols,
					data: [][]driver.Value{
						{
							"del-1", "ep-1", "order.paid", []byte(`{"id":1}`), []byte(`{"X-Test":"1"}`),
							"pending", int64(0), int64(5), now,
							nil, "", "", now, nil,
						},
						{
							"del-2", "ep-1", "order.paid", []byte(`{"id":2}`), []byte(`{}`),
							"pending", int64(1), int64(5), now,
							nil, "", "", now, nil,
						},
					},
				}, nil
			case strings.Contains(query, "WHERE id = ?"):
				if len(args) == 1 && args[0].Value == "missing" {
					return &mockRows{cols: deliveryCols}, nil
				}
				return &mockRows{
					cols: deliveryCols,
					data: [][]driver.Value{
						{
							"del-1", "ep-1", "order.paid", []byte(`{"id":1}`), []byte(`{"X-Test":"1"}`),
							"pending", int64(0), int64(5), now,
							nil, "", "", now, nil,
						},
					},
				}, nil
			case strings.Contains(query, "WHERE status = 'delivered' AND delivered_at < ?"):
				return &mockRows{
					cols: []string{"id"},
					data: [][]driver.Value{{"del-10"}, {"del-11"}},
				}, nil
			default:
				return &mockRows{
					cols: deliveryCols,
					data: [][]driver.Value{
						{
							"del-1", "ep-1", "order.paid", []byte(`{"id":1}`), []byte(`{}`),
							"pending", int64(0), int64(5), now,
							nil, "", "", now, nil,
						},
					},
				}, nil
			}
		},
		execFn: func(query string, args []driver.NamedValue, _ bool) (driver.Result, error) {
			if strings.Contains(query, "WHERE id = ? AND status = 'dead'") && len(args) == 2 && args[1].Value == "not-dead" {
				return driver.RowsAffected(0), nil
			}
			if strings.Contains(query, "DELETE FROM `webhook_deliveries` WHERE id IN") {
				return driver.RowsAffected(2), nil
			}
			return driver.RowsAffected(1), nil
		},
	}

	db := newMockSQLDB(t, state)
	store, err := New(db)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ds := store.Deliveries()

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := ds.InsertDeliveries(core.WithTx(ctx, tx), []core.Delivery{{
		ID:          "del-1",
		EndpointID:  "ep-1",
		EventType:   "order.paid",
		Payload:     []byte(`{"id":1}`),
		Headers:     map[string]string{"X-Test": "1"},
		AvailableAt: now,
		CreatedAt:   now,
	}}); err != nil {
		t.Fatalf("InsertDeliveries: %v", err)
	}
	if !state.queries[0].inTx {
		t.Fatal("expected InsertDeliveries to participate in core.WithTx transaction")
	}

	claimed, err := ds.ClaimBatch(ctx, "worker-1", 10, 30*time.Second, now)
	if err != nil {
		t.Fatalf("ClaimBatch: %v", err)
	}
	if len(claimed) != 2 || claimed[0].Status != core.DeliveryProcessing || claimed[0].Attempts != 1 || claimed[0].LockedBy != "worker-1" {
		t.Fatalf("unexpected claimed deliveries: %+v", claimed)
	}

	if err := ds.RescheduleDeferred(ctx, "del-1", "worker-1", "circuit open", now.Add(time.Minute)); err != nil {
		t.Fatalf("RescheduleDeferred: %v", err)
	}
	if err := ds.MarkDelivered(ctx, "del-1", "worker-1", now); err != nil {
		t.Fatalf("MarkDelivered: %v", err)
	}
	if err := ds.MarkRetry(ctx, "del-2", "worker-1", "timeout", now.Add(time.Minute)); err != nil {
		t.Fatalf("MarkRetry: %v", err)
	}
	if err := ds.MarkDead(ctx, "del-2", "worker-1", "exhausted"); err != nil {
		t.Fatalf("MarkDead: %v", err)
	}

	got, err := ds.GetDelivery(ctx, "del-1")
	if err != nil || got.ID != "del-1" {
		t.Fatalf("GetDelivery: got %+v err=%v", got, err)
	}
	if _, err := ds.GetDelivery(ctx, "missing"); !errors.Is(err, core.ErrDeliveryNotFound) {
		t.Fatalf("expected ErrDeliveryNotFound, got %v", err)
	}

	listed, err := ds.ListDeliveries(ctx, core.DeliveryFilter{EndpointID: "ep-1", EventType: "order.paid", Status: core.DeliveryPending, Limit: 10})
	if err != nil || len(listed) != 1 {
		t.Fatalf("ListDeliveries: got %+v err=%v", listed, err)
	}
	if _, err := ds.ListDeliveries(ctx, core.DeliveryFilter{Offset: 5}); err != nil {
		t.Fatalf("ListDeliveries offset-only: %v", err)
	}

	if err := ds.Replay(ctx, "del-2", now); err != nil {
		t.Fatalf("Replay: %v", err)
	}
	if err := ds.Replay(ctx, "not-dead", now); !errors.Is(err, core.ErrDeliveryNotFound) {
		t.Fatalf("expected ErrDeliveryNotFound on Replay(not-dead), got %v", err)
	}
	if replayed, err := ds.ReplayDeadByEndpoint(ctx, "ep-1", 50, now); err != nil || replayed != 1 {
		t.Fatalf("ReplayDeadByEndpoint(ep-1) = (%d, %v)", replayed, err)
	}
	if replayed, err := ds.ReplayDeadByEndpoint(ctx, "", 50, now); err != nil || replayed != 1 {
		t.Fatalf("ReplayDeadByEndpoint(all) = (%d, %v)", replayed, err)
	}
	if replayed, err := ds.ReplayDeadByEndpoint(ctx, "ep-1", 0, now); err != nil || replayed != 1 {
		t.Fatalf("ReplayDeadByEndpoint(ep-1, unlimited) = (%d, %v)", replayed, err)
	}
	if replayed, err := ds.ReplayDeadByEndpoint(ctx, "", -1, now); err != nil || replayed != 1 {
		t.Fatalf("ReplayDeadByEndpoint(all, unlimited) = (%d, %v)", replayed, err)
	}

	pruned, err := ds.PruneDeliveries(ctx, now, 100)
	if err != nil || pruned != 2 {
		t.Fatalf("PruneDeliveries = (%d, %v), want (2, nil)", pruned, err)
	}

	var (
		sawClaimUpdate        bool
		sawDeferredSQL        bool
		sawDeleteAttempts     bool
		sawDeleteDeliveries   bool
		sawOffsetOnlyLimitSQL bool
		sawReplayLimitSQL     int
		sawReplayUnlimitedSQL int
	)
	for _, q := range state.queries {
		if strings.Contains(q.query, "WHERE id IN (?, ?)") && strings.Contains(q.query, "UPDATE `webhook_deliveries`") {
			sawClaimUpdate = true
		}
		if strings.Contains(q.query, "CASE WHEN attempts > 0 THEN attempts - 1 ELSE 0 END") {
			sawDeferredSQL = true
		}
		if strings.Contains(q.query, "DELETE FROM `webhook_delivery_attempts` WHERE delivery_id IN (?, ?)") {
			sawDeleteAttempts = true
		}
		if strings.Contains(q.query, "DELETE FROM `webhook_deliveries` WHERE id IN (?, ?)") {
			sawDeleteDeliveries = true
		}
		if strings.Contains(q.query, "LIMIT ? OFFSET ?") && len(q.args) == 2 && q.args[0].Value == int64(core.DefaultListDeliveriesLimit) && q.args[1].Value == int64(5) {
			sawOffsetOnlyLimitSQL = true
		}
		if strings.Contains(q.query, "WHERE status = 'dead'") && strings.Contains(q.query, "ORDER BY created_at ASC, id ASC") && strings.Contains(q.query, "FOR UPDATE SKIP LOCKED") {
			if strings.Contains(q.query, "LIMIT ?") {
				sawReplayLimitSQL++
			} else {
				sawReplayUnlimitedSQL++
			}
		}
	}
	if !sawClaimUpdate || !sawDeferredSQL || !sawDeleteAttempts || !sawDeleteDeliveries {
		t.Fatalf("missing expected SQL patterns: claimUpdate=%v deferred=%v delAttempts=%v delDeliveries=%v",
			sawClaimUpdate, sawDeferredSQL, sawDeleteAttempts, sawDeleteDeliveries)
	}
	if !sawOffsetOnlyLimitSQL {
		t.Fatal("expected ListDeliveries(Limit:0, Offset:5) to emit the default LIMIT with OFFSET ?")
	}
	if sawReplayLimitSQL != 2 || sawReplayUnlimitedSQL != 2 {
		t.Fatalf("expected 2 limited and 2 unlimited ReplayDeadByEndpoint queries, got limited=%d unlimited=%d",
			sawReplayLimitSQL, sawReplayUnlimitedSQL)
	}
}

func TestPruneDeliveriesEmptyBatchSkipsDelete(t *testing.T) {
	state := &mockDBState{
		queryFn: func(_ string, _ []driver.NamedValue, _ bool) (driver.Rows, error) {
			return &mockRows{cols: []string{"id"}}, nil
		},
		execFn: func(query string, _ []driver.NamedValue, _ bool) (driver.Result, error) {
			t.Fatalf("unexpected exec when no deliveries to prune: %s", query)
			return nil, nil
		},
	}
	db := newMockSQLDB(t, state)
	store, _ := New(db)

	pruned, err := store.PruneDeliveries(context.Background(), time.Now().UTC(), 100)
	if err != nil || pruned != 0 {
		t.Fatalf("PruneDeliveries = (%d, %v), want (0, nil)", pruned, err)
	}
}

func TestAttemptStoreSanitizesUTF8AndListsOrdered(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 27, 6, 0, 0, 0, time.UTC)

	state := &mockDBState{
		queryFn: func(query string, _ []driver.NamedValue, _ bool) (driver.Rows, error) {
			if !strings.Contains(query, "ORDER BY created_at ASC, attempt_number ASC, id ASC") {
				t.Fatalf("unexpected attempt ordering query: %s", query)
			}
			return &mockRows{
				cols: []string{"id", "delivery_id", "endpoint_id", "attempt_number", "status_code", "response_body", "error_message", "duration_ms", "created_at"},
				data: [][]driver.Value{
					{"att-1", "del-1", "ep-1", int64(1), int64(502), "bad gateway", "upstream 502", int64(42), now},
					{"att-2", "del-1", "ep-1", int64(2), int64(200), "ok", "", int64(15), now.Add(time.Second)},
				},
			}, nil
		},
	}
	db := newMockSQLDB(t, state)
	store, _ := New(db)

	invalidBody := string([]byte{'e', 'r', 'r', 0xff, 0x00, '!'})
	invalidErr := string([]byte{'f', 'a', 'i', 'l', 0xfe, 0x00})
	if err := store.RecordAttempt(ctx, core.DeliveryAttempt{
		DeliveryID:    "del-1",
		EndpointID:    "ep-1",
		AttemptNumber: 1,
		StatusCode:    502,
		ResponseBody:  invalidBody,
		ErrorMessage:  invalidErr,
		DurationMs:    42,
		CreatedAt:     now,
	}); err != nil {
		t.Fatalf("RecordAttempt: %v", err)
	}

	recordedResp := state.queries[0].args[5].Value.(string)
	recordedErr := state.queries[0].args[6].Value.(string)
	if !utf8.ValidString(recordedResp) || strings.ContainsRune(recordedResp, 0) {
		t.Fatalf("response_body not sanitized: %q", recordedResp)
	}
	if !utf8.ValidString(recordedErr) || strings.ContainsRune(recordedErr, 0) {
		t.Fatalf("error_message not sanitized: %q", recordedErr)
	}

	attempts, err := store.ListAttempts(ctx, "del-1")
	if err != nil {
		t.Fatalf("ListAttempts: %v", err)
	}
	if len(attempts) != 2 || attempts[0].AttemptNumber != 1 || attempts[1].AttemptNumber != 2 {
		t.Fatalf("unexpected attempts: %+v", attempts)
	}
}

func TestInboundStoreInsertIgnoreFirstReclaimAndDeadlockRetry(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 27, 6, 0, 0, 0, time.UTC)

	t.Run("fresh insert runs plain INSERT first with no DELETE", func(t *testing.T) {
		state := &mockDBState{
			execFn: func(query string, _ []driver.NamedValue, inTx bool) (driver.Result, error) {
				if inTx {
					t.Fatal("expected autocommit exec")
				}
				if strings.Contains(query, "INSERT IGNORE") {
					t.Fatalf("must not use INSERT IGNORE, got: %s", query)
				}
				if !strings.Contains(query, "ON DUPLICATE KEY UPDATE") {
					t.Fatalf("expected atomic ON DUPLICATE KEY UPDATE, got: %s", query)
				}
				return mockLastIDResult{lastID: 0, affected: 1}, nil
			},
		}
		db := newMockSQLDB(t, state)
		store, _ := New(db)

		ok, err := store.RecordIfAbsent(ctx, "stripe", "evt_1", now, now.Add(time.Hour))
		if err != nil || !ok {
			t.Fatalf("RecordIfAbsent = (%v, %v), want (true, nil)", ok, err)
		}
		if len(state.queries) != 1 {
			t.Fatalf("expected 1 query, got %d", len(state.queries))
		}
	})

	t.Run("duplicate non-expired returns false when LastInsertId==2", func(t *testing.T) {
		state := &mockDBState{
			execFn: func(query string, _ []driver.NamedValue, _ bool) (driver.Result, error) {
				if !strings.Contains(query, "ON DUPLICATE KEY UPDATE") {
					t.Fatalf("expected atomic ON DUPLICATE KEY UPDATE, got: %s", query)
				}
				return mockLastIDResult{lastID: 2, affected: 0}, nil
			},
		}
		db := newMockSQLDB(t, state)
		store, _ := New(db)

		ok, err := store.RecordIfAbsent(ctx, "stripe", "evt_dup", now, now.Add(time.Hour))
		if err != nil || ok {
			t.Fatalf("RecordIfAbsent = (%v, %v), want (false, nil)", ok, err)
		}
		if len(state.queries) != 1 {
			t.Fatalf("expected single atomic query, got %d", len(state.queries))
		}
	})

	t.Run("expired reclaim returns true when LastInsertId==1", func(t *testing.T) {
		state := &mockDBState{
			execFn: func(query string, _ []driver.NamedValue, inTx bool) (driver.Result, error) {
				if inTx {
					t.Fatal("expected autocommit reclaim")
				}
				if !strings.Contains(query, "LAST_INSERT_ID(1)") {
					t.Fatalf("expected LAST_INSERT_ID(1) reclaim sentinel, got: %s", query)
				}
				return mockLastIDResult{lastID: 1, affected: 2}, nil
			},
		}
		db := newMockSQLDB(t, state)
		store, _ := New(db)

		ok, err := store.RecordIfAbsent(ctx, "stripe", "evt_exp", now, now.Add(time.Hour))
		if err != nil || !ok {
			t.Fatalf("RecordIfAbsent = (%v, %v), want (true, nil)", ok, err)
		}
		if len(state.queries) != 1 {
			t.Fatalf("expected single atomic query, got %d", len(state.queries))
		}
	})

	t.Run("external tx reclaims expired marker inside caller tx without deadlock retry", func(t *testing.T) {
		state := &mockDBState{
			execFn: func(query string, _ []driver.NamedValue, inTx bool) (driver.Result, error) {
				if !inTx {
					t.Fatal("expected exec inside caller tx")
				}
				if !strings.Contains(query, "ON DUPLICATE KEY UPDATE") {
					t.Fatalf("expected ON DUPLICATE KEY UPDATE, got: %s", query)
				}
				return mockLastIDResult{lastID: 1, affected: 2}, nil
			},
		}
		db := newMockSQLDB(t, state)
		store, _ := New(db)

		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("BeginTx: %v", err)
		}
		defer func() { _ = tx.Rollback() }()

		ok, err := store.RecordIfAbsent(core.WithTx(ctx, tx), "stripe", "evt_tx", now, now.Add(time.Hour))
		if err != nil || !ok {
			t.Fatalf("RecordIfAbsent in tx = (%v, %v), want (true, nil)", ok, err)
		}
		if len(state.queries) != 1 {
			t.Fatalf("expected single atomic query in caller tx, got %d", len(state.queries))
		}
	})

	t.Run("reclaim retries 1213 deadlock and returns ErrDeadlockRetryExhausted on exhaustion", func(t *testing.T) {
		calls := 0
		state := &mockDBState{
			execFn: func(_ string, _ []driver.NamedValue, _ bool) (driver.Result, error) {
				calls++
				if calls == 1 {
					return nil, errors.New("Error 1213 (40001): Deadlock found")
				}
				return mockLastIDResult{lastID: 1, affected: 2}, nil
			},
		}
		db := newMockSQLDB(t, state)
		store, _ := New(db)

		ok, err := store.RecordIfAbsent(ctx, "stripe", "evt_dl", now, now.Add(time.Hour))
		if err != nil || !ok {
			t.Fatalf("RecordIfAbsent after 1213 retry = (%v, %v), want (true, nil)", ok, err)
		}

		// Exhaust retries on persistent 1213.
		attempts := 0
		stateExhaust := &mockDBState{
			execFn: func(_ string, _ []driver.NamedValue, _ bool) (driver.Result, error) {
				attempts++
				return nil, errors.New("Error 1213 (40001): Deadlock found")
			},
		}
		dbExhaust := newMockSQLDB(t, stateExhaust)
		storeExhaust, _ := New(dbExhaust)

		_, err = storeExhaust.RecordIfAbsent(ctx, "stripe", "evt_exhaust", now, now.Add(time.Hour))
		if !errors.Is(err, core.ErrDeadlockRetryExhausted) {
			t.Fatalf("expected ErrDeadlockRetryExhausted, got %v", err)
		}
		if attempts != maxDeadlockAttempts {
			t.Fatalf("expected %d attempts, got %d", maxDeadlockAttempts, attempts)
		}
	})

	t.Run("PruneInbound deletes expired rows", func(t *testing.T) {
		state := &mockDBState{
			queryFn: func(query string, _ []driver.NamedValue, inTx bool) (driver.Rows, error) {
				if !inTx || !strings.Contains(query, "FOR UPDATE SKIP LOCKED") {
					t.Fatalf("expected PruneInbound SELECT ... FOR UPDATE SKIP LOCKED in tx, got inTx=%v query=%s", inTx, query)
				}
				return &mockRows{
					cols: []string{"source", "event_id"},
					data: [][]driver.Value{
						{"stripe", "e1"},
						{"stripe", "e2"},
						{"stripe", "e3"},
						{"stripe", "e4"},
					},
				}, nil
			},
			execFn: func(query string, _ []driver.NamedValue, inTx bool) (driver.Result, error) {
				norm := strings.Join(strings.Fields(query), " ")
				if strings.Contains(norm, "DELETE FROM `webhook_inbound_events` WHERE source = ? AND event_id = ?") {
					return driver.RowsAffected(1), nil
				}
				if !inTx || !strings.Contains(norm, "DELETE FROM `webhook_inbound_events` WHERE (source, event_id) IN") {
					t.Fatalf("unexpected PruneInbound query (inTx=%v): %s", inTx, query)
				}
				return driver.RowsAffected(4), nil
			},
		}
		db := newMockSQLDB(t, state)
		store, _ := New(db)

		deleted, err := store.PruneInbound(ctx, now, 250)
		if err != nil || deleted != 4 {
			t.Fatalf("PruneInbound = (%d, %v), want (4, nil)", deleted, err)
		}
		if err := store.DeleteInbound(ctx, "stripe", "evt_1"); err != nil {
			t.Fatalf("DeleteInbound: %v", err)
		}
	})
	if !isDeadlockError(errors.New("Error 1213 (40001): Deadlock")) || !isDeadlockError(errors.New("SQLSTATE 40001")) {
		t.Fatal("expected Error 1213 and SQLSTATE 40001 to match isDeadlockError")
	}
	if isDeadlockError(errors.New("duplicate key value 1213")) {
		t.Fatal("did not expect bare '1213' substring to match isDeadlockError")
	}
	if stmts := splitStatements("-- c;\n# h;\nCREATE TABLE `t` (x TEXT DEFAULT 'a;b\\'c'); /* b; */ CREATE TABLE `u` (y INT);"); len(stmts) != 2 {
		t.Fatalf("expected 2 statements from MySQL splitStatements, got %d: %#v", len(stmts), stmts)
	}
}

type zeroMySQLNumErr struct{ Number int }

func (zeroMySQLNumErr) Error() string { return "Error 1062: Duplicate entry" }

type codeMySQLNumErr struct {
	Number uint16
	msg    string
}

func (e codeMySQLNumErr) Error() string { return e.msg }

func TestHasMySQLErrorNumberAndChunkedPruneInbound(t *testing.T) {
	if !isDuplicateKeyError(zeroMySQLNumErr{Number: 0}) {
		t.Fatal("expected Number=0 not to suppress duplicate key fallback")
	}
	if !isDuplicateKeyError(errors.Join(codeMySQLNumErr{Number: 1406, msg: "too long"}, codeMySQLNumErr{Number: 1062, msg: "dup"})) {
		t.Fatal("expected errors.Join containing 1062 to match duplicate key")
	}
	if !isDeadlockError(errors.Join(codeMySQLNumErr{Number: 1406, msg: "too long"}, codeMySQLNumErr{Number: 1213, msg: "deadlock"})) {
		t.Fatal("expected errors.Join containing 1213 to match deadlock")
	}

	total := (batchChunkSize / 2) + 5
	data := make([][]driver.Value, total)
	for i := range total {
		data[i] = []driver.Value{"stripe", "evt-" + string(rune('a'+(i%26))) + "-" + string(rune('a'+((i/26)%26)))}
	}
	var deleteCalls int
	state := &mockDBState{
		queryFn: func(_ string, _ []driver.NamedValue, _ bool) (driver.Rows, error) {
			return &mockRows{cols: []string{"source", "event_id"}, data: data}, nil
		},
		execFn: func(query string, _ []driver.NamedValue, _ bool) (driver.Result, error) {
			if strings.Contains(query, "DELETE FROM") {
				deleteCalls++
				return driver.RowsAffected(1), nil
			}
			return driver.RowsAffected(0), nil
		},
	}
	db := newMockSQLDB(t, state)
	store, _ := New(db)
	deleted, err := store.PruneInbound(context.Background(), time.Now().UTC(), total)
	if err != nil {
		t.Fatalf("PruneInbound chunked: %v", err)
	}
	if deleteCalls != 2 || deleted != 2 {
		t.Fatalf("expected 2 chunked DELETE calls and deleted=2, got calls=%d deleted=%d", deleteCalls, deleted)
	}

	// RecordEndpointFailure and TryAcquireHalfOpenProbe must honor core.WithTx.
	var sawFailInTx, sawProbeInTx bool
	txState := &mockDBState{
		queryFn: func(_ string, _ []driver.NamedValue, inTx bool) (driver.Rows, error) {
			sawFailInTx = inTx
			now := time.Now().UTC()
			return &mockRows{
				cols: []string{"id", "url", "secret", "previous_secret", "previous_secret_expires_at", "event_types", "status", "consecutive_failures", "circuit_state", "circuit_open_until", "disabled_at", "disabled_reason", "metadata", "created_at", "updated_at"},
				data: [][]driver.Value{{"ep-1", "https://example.com/hook", "sec", "", nil, []byte(`["order.paid"]`), "active", int64(1), "closed", nil, nil, "", []byte(`{}`), now, now}},
			}, nil
		},
		execFn: func(query string, _ []driver.NamedValue, inTx bool) (driver.Result, error) {
			if strings.Contains(query, "circuit_state = 'half_open'") {
				sawProbeInTx = inTx
			}
			return driver.RowsAffected(1), nil
		},
	}
	txDB := newMockSQLDB(t, txState)
	txStore, _ := New(txDB)
	extTx, err := txDB.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	defer func() { _ = extTx.Rollback() }()
	txCtx := core.WithTx(context.Background(), extTx)
	if _, err := txStore.RecordEndpointFailure(txCtx, "ep-1", core.FailurePolicy{FailureThreshold: 3, Cooldown: time.Minute}, time.Now().UTC()); err != nil {
		t.Fatalf("RecordEndpointFailure in tx: %v", err)
	}
	if _, err := txStore.TryAcquireHalfOpenProbe(txCtx, "ep-1", time.Now().UTC(), 30*time.Second); err != nil {
		t.Fatalf("TryAcquireHalfOpenProbe in tx: %v", err)
	}
	if !sawFailInTx || !sawProbeInTx {
		t.Fatalf("expected RecordEndpointFailure (%v) and TryAcquireHalfOpenProbe (%v) in caller tx", sawFailInTx, sawProbeInTx)
	}
	for _, q := range txState.queries {
		if !q.inTx {
			t.Fatalf("expected all queries in caller tx, saw non-tx query: %s", q.query)
		}
	}
}

type mockLastIDResult struct {
	lastID   int64
	affected int64
}

func (r mockLastIDResult) LastInsertId() (int64, error) { return r.lastID, nil }
func (r mockLastIDResult) RowsAffected() (int64, error) { return r.affected, nil }
