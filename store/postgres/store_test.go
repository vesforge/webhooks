package postgres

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

func endpointCols() []string {
	return []string{
		"id", "url", "secret", "previous_secret", "previous_secret_expires_at",
		"event_types", "status", "consecutive_failures", "circuit_state",
		"circuit_open_until", "disabled_at", "disabled_reason", "metadata",
		"created_at", "updated_at",
	}
}

func deliveryCols() []string {
	return []string{
		"id", "endpoint_id", "event_type", "payload", "headers",
		"status", "attempts", "max_attempts", "available_at",
		"locked_until", "locked_by", "last_error", "created_at", "delivered_at",
	}
}

func TestNewValidationTableNamesAndTxExtractor(t *testing.T) {
	if _, err := New(nil); !errors.Is(err, ErrNilDB) {
		t.Fatalf("expected ErrNilDB, got %v", err)
	}

	db := newMockSQLDB(t, &mockDBState{})
	if _, err := New(db, WithSchema("bad;schema")); !errors.Is(err, core.ErrInvalidIdentifier) {
		t.Fatalf("expected ErrInvalidIdentifier for schema, got %v", err)
	}
	if _, err := New(db, WithTablePrefix("bad-prefix")); !errors.Is(err, core.ErrInvalidIdentifier) {
		t.Fatalf("expected ErrInvalidIdentifier for prefix, got %v", err)
	}

	store, err := New(db, WithSchema("billing"), WithTablePrefix("wh"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if got := store.tableName("webhook_deliveries"); got != `"billing"."wh_webhook_deliveries"` {
		t.Fatalf("unexpected tableName: %s", got)
	}
	if _, err := New(db, WithSchema(strings.Repeat("a", core.MaxSchemaLength+1))); !errors.Is(err, core.ErrInvalidIdentifier) {
		t.Fatalf("expected ErrInvalidIdentifier for oversized schema, got %v", err)
	}
	if _, err := New(db, WithTablePrefix(strings.Repeat("p", core.MaxTablePrefixLength+1))); !errors.Is(err, core.ErrInvalidIdentifier) {
		t.Fatalf("expected ErrInvalidIdentifier for oversized prefix, got %v", err)
	}
	if store.Endpoints() == nil || store.Deliveries() == nil || store.Attempts() == nil || store.Inbound() == nil {
		t.Fatal("expected non-nil sub-store accessors")
	}

	var _ core.Store = store
	var _ interface {
		ListEndpoints(context.Context, core.EndpointFilter) ([]core.Endpoint, error)
		GetDelivery(context.Context, string) (core.Delivery, error)
		ListDeliveries(context.Context, core.DeliveryFilter) ([]core.Delivery, error)
	} = store

	// Custom TxExtractor overrides context transaction resolution.
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	defer func() { _ = tx.Rollback() }()

	customStore, err := New(db, WithTxExtractor(func(context.Context) core.DBTX { return tx }))
	if err != nil {
		t.Fatalf("New customStore: %v", err)
	}
	if got := customStore.txOrDB(context.Background()); got != tx {
		t.Fatalf("expected custom TxExtractor to supply tx")
	}
}

func TestMigrateRewritesSchemaAndPrefix(t *testing.T) {
	state := &mockDBState{}
	db := newMockSQLDB(t, state)
	store, err := New(db, WithSchema("billing"), WithTablePrefix("wh_"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if err := store.Migrate(context.Background()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	if len(state.queries) < 4 {
		t.Fatalf("expected lock + schema + migration + unlock queries, got %d", len(state.queries))
	}
	if !strings.Contains(state.queries[0].query, "pg_advisory_lock") {
		t.Fatalf("expected advisory lock as first query: %s", state.queries[0].query)
	}
	if !strings.Contains(state.queries[1].query, `CREATE SCHEMA IF NOT EXISTS "billing"`) {
		t.Fatalf("unexpected schema query: %s", state.queries[1].query)
	}
	if !strings.Contains(state.queries[len(state.queries)-1].query, "pg_advisory_unlock") {
		t.Fatalf("expected advisory unlock as last query: %s", state.queries[len(state.queries)-1].query)
	}
	var all strings.Builder
	for _, q := range state.queries[2 : len(state.queries)-1] {
		all.WriteString(q.query)
		all.WriteByte('\n')
	}
	mig := all.String()
	for _, want := range []string{
		`"billing"."wh_webhook_endpoints"`,
		`"billing"."wh_webhook_deliveries"`,
		`"billing"."wh_webhook_delivery_attempts"`,
		`"billing"."wh_webhook_inbound_events"`,
		`"idx_wh_webhook_endpoints_status"`,
		`"idx_wh_webhook_deliveries_pending"`,
		`"idx_wh_webhook_deliveries_processing"`,
		`"idx_wh_webhook_deliveries_delivered"`,
		`"idx_wh_webhook_deliveries_endpoint"`,
		`"idx_wh_webhook_deliveries_status_created"`,
		`"idx_wh_webhook_delivery_attempts_delivery"`,
		`"idx_wh_webhook_inbound_events_expires"`,
	} {
		if !strings.Contains(mig, want) {
			t.Fatalf("expected rewritten migration to contain %q, got:\n%s", want, mig)
		}
	}
	if strings.Contains(mig, `"billing"."idx_wh_`) {
		t.Fatalf("index name must not include schema prefix in postgres:\n%s", mig)
	}
}

func TestSplitStatementsHandlesCommentsStringsAndDollarQuotes(t *testing.T) {
	input := `
	-- comment with; semicolon
	CREATE TABLE "t" (x TEXT DEFAULT 'a;b''c');
	/* outer /* nested; comment */ still comment; */
	CREATE FUNCTION f() RETURNS void AS $body$
	BEGIN
		PERFORM 'x;y';
	END;
	$body$ LANGUAGE plpgsql;
	-- trailing comment-only fragment should be skipped
	`
	stmts := splitStatements(input)
	if len(stmts) != 2 {
		t.Fatalf("expected 2 statements, got %d: %#v", len(stmts), stmts)
	}
}

func TestEndpointStoreCRUDCircuitBreakerAndProbes(t *testing.T) {
	now := time.Date(2026, 12, 27, 6, 0, 0, 0, time.UTC)
	openUntil := now.Add(time.Minute)

	t.Run("create_and_conflict", func(t *testing.T) {
		var calls int
		state := &mockDBState{
			execFn: func(query string, _ []driver.NamedValue, _ bool) (driver.Result, error) {
				if !strings.Contains(query, "ON CONFLICT (id) DO NOTHING") {
					t.Fatalf("expected ON CONFLICT (id) DO NOTHING, got: %s", query)
				}
				calls++
				if calls == 1 {
					return driver.RowsAffected(1), nil
				}
				return driver.RowsAffected(0), nil
			},
		}
		db := newMockSQLDB(t, state)
		store, _ := New(db)
		epStore := store.Endpoints()

		if err := epStore.CreateEndpoint(context.Background(), core.Endpoint{URL: "https://example.com"}); !errors.Is(err, core.ErrEmptyEndpointID) {
			t.Fatalf("expected ErrEmptyEndpointID, got %v", err)
		}
		if err := epStore.CreateEndpoint(context.Background(), core.Endpoint{ID: "ep-1"}); !errors.Is(err, core.ErrEmptyURL) {
			t.Fatalf("expected ErrEmptyURL, got %v", err)
		}

		ep := core.Endpoint{
			ID:         "ep-1",
			URL:        "https://example.com/wh",
			Secret:     "whsec_abc",
			EventTypes: []string{"order.paid"},
			Metadata:   map[string]string{"env": "prod"},
			CreatedAt:  now,
			UpdatedAt:  now,
		}
		if err := epStore.CreateEndpoint(context.Background(), ep); err != nil {
			t.Fatalf("CreateEndpoint: %v", err)
		}
		if err := epStore.CreateEndpoint(context.Background(), ep); !errors.Is(err, core.ErrEndpointAlreadyExists) {
			t.Fatalf("expected ErrEndpointAlreadyExists, got %v", err)
		}
	})

	t.Run("get_list_and_enable_disable", func(t *testing.T) {
		state := &mockDBState{
			queryFn: func(query string, _ []driver.NamedValue, _ bool) (driver.Rows, error) {
				if strings.Contains(query, "WHERE id = $1") {
					return &mockRows{cols: endpointCols()}, nil
				}
				return &mockRows{
					cols: endpointCols(),
					data: [][]driver.Value{
						{
							"ep-1", "https://example.com/wh", "whsec_abc", "", nil,
							[]byte(`["order.paid"]`), "active", int64(0), "closed",
							nil, nil, "", []byte(`{"env":"prod"}`), now, now,
						},
					},
				}, nil
			},
		}
		db := newMockSQLDB(t, state)
		store, _ := New(db)

		if _, err := store.GetEndpoint(context.Background(), ""); !errors.Is(err, core.ErrEmptyEndpointID) {
			t.Fatalf("expected ErrEmptyEndpointID, got %v", err)
		}
		if _, err := store.GetEndpoint(context.Background(), "missing"); !errors.Is(err, core.ErrEndpointNotFound) {
			t.Fatalf("expected ErrEndpointNotFound, got %v", err)
		}

		forEvent, err := store.ListEndpointsForEvent(context.Background(), "order.paid")
		if err != nil || len(forEvent) != 1 || forEvent[0].ID != "ep-1" || forEvent[0].Metadata["env"] != "prod" {
			t.Fatalf("unexpected ListEndpointsForEvent: %+v err=%v", forEvent, err)
		}

		filtered, err := store.ListEndpoints(context.Background(), core.EndpointFilter{
			Status:    core.EndpointActive,
			EventType: "order.paid",
			Limit:     10,
			Offset:    0,
		})
		if err != nil || len(filtered) != 1 || filtered[0].EventTypes[0] != "order.paid" {
			t.Fatalf("unexpected ListEndpoints: %+v err=%v", filtered, err)
		}

		if err := store.EnableEndpoint(context.Background(), "ep-1", now); err != nil {
			t.Fatalf("EnableEndpoint: %v", err)
		}
		if err := store.DisableEndpoint(context.Background(), "ep-1", "manual", now); err != nil {
			t.Fatalf("DisableEndpoint: %v", err)
		}
	})

	t.Run("circuit_breaker_and_half_open_probe", func(t *testing.T) {
		var probeCalls int
		state := &mockDBState{
			execFn: func(query string, _ []driver.NamedValue, _ bool) (driver.Result, error) {
				if strings.Contains(query, "SET circuit_state = 'half_open'") {
					if !strings.Contains(query, "(circuit_state = 'open' OR circuit_state = 'half_open')") {
						t.Fatalf("expected TryAcquireHalfOpenProbe to allow reclaiming expired half_open probes, got: %s", query)
					}
					if !strings.Contains(query, "status = 'active'") || !strings.Contains(query, "(circuit_open_until IS NULL OR circuit_open_until <= $1)") {
						t.Fatalf("expected active status and lease expiry predicate in TryAcquireHalfOpenProbe, got: %s", query)
					}
					probeCalls++
					if probeCalls == 1 || probeCalls == 3 {
						return driver.RowsAffected(1), nil
					}
					return driver.RowsAffected(0), nil
				}
				return driver.RowsAffected(1), nil
			},
			queryFn: func(query string, _ []driver.NamedValue, _ bool) (driver.Rows, error) {
				if !strings.Contains(query, "UPDATE") || !strings.Contains(query, "RETURNING") {
					t.Fatalf("expected atomic single-statement UPDATE ... RETURNING, got: %s", query)
				}
				return &mockRows{
					cols: endpointCols(),
					data: [][]driver.Value{
						{
							"ep-1", "https://example.com/wh", "whsec_abc", "", nil,
							[]byte(`[]`), "disabled", int64(5), "open",
							openUntil, now, "too many failures", []byte(`{}`), now, now,
						},
					},
				}, nil
			},
		}
		db := newMockSQLDB(t, state)
		store, _ := New(db)

		updated, err := store.RecordEndpointFailure(context.Background(), "ep-1", core.FailurePolicy{
			FailureThreshold:     3,
			Cooldown:             time.Minute,
			AutoDisableThreshold: 5,
			DisableReason:        "too many failures",
		}, now)
		if err != nil {
			t.Fatalf("RecordEndpointFailure: %v", err)
		}
		if updated.ConsecutiveFailures != 5 || updated.CircuitState != core.CircuitOpen || updated.Status != core.EndpointDisabled {
			t.Fatalf("unexpected updated endpoint: %+v", updated)
		}

		won, err := store.TryAcquireHalfOpenProbe(context.Background(), "ep-1", now.Add(2*time.Minute), 30*time.Second)
		if err != nil || !won {
			t.Fatalf("expected first probe to win, got (%v, %v)", won, err)
		}
		won, err = store.TryAcquireHalfOpenProbe(context.Background(), "ep-1", now.Add(2*time.Minute), 30*time.Second)
		if err != nil || won {
			t.Fatalf("expected second probe to lose, got (%v, %v)", won, err)
		}
		// Expired half_open probe lease after probeLease elapses can be reclaimed.
		won, err = store.TryAcquireHalfOpenProbe(context.Background(), "ep-1", now.Add(3*time.Minute), 30*time.Second)
		if err != nil || !won {
			t.Fatalf("expected expired half_open probe reclaim to win, got (%v, %v)", won, err)
		}

		if err := store.RecordEndpointSuccess(context.Background(), "ep-1", now.Add(3*time.Minute)); err != nil {
			t.Fatalf("RecordEndpointSuccess: %v", err)
		}
	})
}

func TestDeliveryStoreLifecycleAndPrune(t *testing.T) {
	now := time.Date(2026, 12, 27, 6, 0, 0, 0, time.UTC)
	leaseEnd := now.Add(30 * time.Second)

	state := &mockDBState{
		queryFn: func(query string, _ []driver.NamedValue, _ bool) (driver.Rows, error) {
			if strings.Contains(query, "FOR UPDATE SKIP LOCKED") {
				return &mockRows{
					cols: deliveryCols(),
					data: [][]driver.Value{
						{
							"del-1", "ep-1", "order.paid", []byte(`{"id":"1"}`), []byte(`{"X-Trace":"abc"}`),
							"processing", int64(1), int64(5), now,
							leaseEnd, "w-1", "", now, nil,
						},
					},
				}, nil
			}
			if strings.Contains(query, "WHERE id = $1") {
				return &mockRows{
					cols: deliveryCols(),
					data: [][]driver.Value{
						{
							"del-1", "ep-1", "order.paid", []byte(`{"id":"1"}`), []byte(`{"X-Trace":"abc"}`),
							"dead", int64(5), int64(5), now,
							nil, "", "500 error", now, nil,
						},
					},
				}, nil
			}
			return &mockRows{
				cols: deliveryCols(),
				data: [][]driver.Value{
					{
						"del-1", "ep-1", "order.paid", []byte(`{"id":"1"}`), []byte(`{}`),
						"pending", int64(0), int64(5), now,
						nil, "", "", now, nil,
					},
				},
			}, nil
		},
	}

	db := newMockSQLDB(t, state)
	store, err := New(db)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	defer func() { _ = tx.Rollback() }()

	txCtx := core.WithTx(context.Background(), tx)
	if err := store.InsertDeliveries(txCtx, []core.Delivery{{
		ID:          "del-1",
		EndpointID:  "ep-1",
		EventType:   "order.paid",
		Payload:     []byte(`{"id":"1"}`),
		Headers:     map[string]string{"X-Trace": "abc"},
		MaxAttempts: 5,
		AvailableAt: now,
		CreatedAt:   now,
	}}); err != nil {
		t.Fatalf("InsertDeliveries: %v", err)
	}
	if !state.queries[0].inTx {
		t.Fatal("expected InsertDeliveries to execute inside active tx from context")
	}

	claimed, err := store.ClaimBatch(context.Background(), "w-1", 10, 30*time.Second, now)
	if err != nil {
		t.Fatalf("ClaimBatch: %v", err)
	}
	if len(claimed) != 1 || claimed[0].Headers["X-Trace"] != "abc" || claimed[0].Attempts != 1 {
		t.Fatalf("unexpected claimed deliveries: %+v", claimed)
	}

	if err := store.RescheduleDeferred(context.Background(), "del-1", "w-1", "circuit open", now.Add(time.Minute)); err != nil {
		t.Fatalf("RescheduleDeferred: %v", err)
	}
	if err := store.MarkRetry(context.Background(), "del-1", "w-1", "timeout", now.Add(2*time.Minute)); err != nil {
		t.Fatalf("MarkRetry: %v", err)
	}
	if err := store.MarkDead(context.Background(), "del-1", "w-1", "exhausted"); err != nil {
		t.Fatalf("MarkDead: %v", err)
	}
	if err := store.MarkDelivered(context.Background(), "del-1", "w-1", now.Add(3*time.Minute)); err != nil {
		t.Fatalf("MarkDelivered: %v", err)
	}

	got, err := store.GetDelivery(context.Background(), "del-1")
	if err != nil || got.Status != core.DeliveryDead {
		t.Fatalf("unexpected GetDelivery: %+v err=%v", got, err)
	}
	listed, err := store.ListDeliveries(context.Background(), core.DeliveryFilter{
		EndpointID: "ep-1",
		Status:     core.DeliveryPending,
		Limit:      10,
	})
	if err != nil || len(listed) != 1 {
		t.Fatalf("unexpected ListDeliveries: %+v err=%v", listed, err)
	}

	if err := store.Replay(context.Background(), "del-1", now); err != nil {
		t.Fatalf("Replay: %v", err)
	}
	if _, err := store.ReplayDeadByEndpoint(context.Background(), "ep-1", 50, now); err != nil {
		t.Fatalf("ReplayDeadByEndpoint: %v", err)
	}
	if _, err := store.PruneDeliveries(context.Background(), now, 500); err != nil {
		t.Fatalf("PruneDeliveries: %v", err)
	}

	var sawDeferred, sawPruneCTE bool
	for _, q := range state.queries {
		if strings.Contains(q.query, "GREATEST(attempts - 1, 0)") {
			sawDeferred = true
		}
		if strings.Contains(q.query, "deleted_attempts AS") && strings.Contains(q.query, `DELETE FROM "webhook_delivery_attempts"`) && strings.Contains(q.query, `DELETE FROM "webhook_deliveries"`) {
			sawPruneCTE = true
		}
	}
	if !sawDeferred {
		t.Fatal("expected RescheduleDeferred to use GREATEST(attempts - 1, 0)")
	}
	if !sawPruneCTE {
		t.Fatal("expected PruneDeliveries to execute atomic CTE deleting attempts then deliveries")
	}
}

func TestClaimBatchSortsByAvailableAtAndID(t *testing.T) {
	t0 := time.Date(2026, 12, 27, 6, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Millisecond)
	t2 := t0.Add(2 * time.Millisecond)
	leaseEnd := t0.Add(30 * time.Second)

	state := &mockDBState{
		queryFn: func(_ string, _ []driver.NamedValue, _ bool) (driver.Rows, error) {
			// Intentionally return rows out of order from UPDATE ... RETURNING.
			return &mockRows{
				cols: deliveryCols(),
				data: [][]driver.Value{
					{"del-c", "ep-1", "e", []byte(`{}`), []byte(`{}`), "processing", int64(1), int64(5), t2, leaseEnd, "w-1", "", t0, nil},
					{"del-b", "ep-1", "e", []byte(`{}`), []byte(`{}`), "processing", int64(1), int64(5), t1, leaseEnd, "w-1", "", t0, nil},
					{"del-a", "ep-1", "e", []byte(`{}`), []byte(`{}`), "processing", int64(1), int64(5), t1, leaseEnd, "w-1", "", t0, nil},
				},
			}, nil
		},
	}

	db := newMockSQLDB(t, state)
	store, err := New(db)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	claimed, err := store.ClaimBatch(context.Background(), "w-1", 10, 30*time.Second, t2)
	if err != nil {
		t.Fatalf("ClaimBatch: %v", err)
	}
	want := []string{"del-a", "del-b", "del-c"}
	if len(claimed) != len(want) {
		t.Fatalf("len(claimed) = %d, want %d", len(claimed), len(want))
	}
	for i, id := range want {
		if claimed[i].ID != id {
			t.Fatalf("claimed[%d].ID = %q, want %q", i, claimed[i].ID, id)
		}
	}
}

func TestAttemptStoreSanitizesUTF8AndListsOrdered(t *testing.T) {
	now := time.Date(2026, 12, 27, 6, 0, 0, 0, time.UTC)
	state := &mockDBState{
		queryFn: func(query string, _ []driver.NamedValue, _ bool) (driver.Rows, error) {
			if !strings.Contains(query, "ORDER BY created_at ASC, attempt_number ASC, id ASC") {
				t.Fatalf("expected chronological ordered attempt query, got: %s", query)
			}
			return &mockRows{
				cols: []string{"id", "delivery_id", "endpoint_id", "attempt_number", "status_code", "response_body", "error_message", "duration_ms", "created_at"},
				data: [][]driver.Value{
					{"att-1", "del-1", "ep-1", int64(1), int64(500), "fail", "err", int64(42), now},
				},
			}, nil
		},
	}

	db := newMockSQLDB(t, state)
	store, _ := New(db)

	badText := string([]byte{'b', 'a', 'd', 0xff, 0x00, '!'})
	if err := store.RecordAttempt(context.Background(), core.DeliveryAttempt{
		ID:            "att-1",
		DeliveryID:    "del-1",
		EndpointID:    "ep-1",
		AttemptNumber: 1,
		StatusCode:    500,
		ResponseBody:  badText,
		ErrorMessage:  badText,
		DurationMs:    42,
		CreatedAt:     now,
	}); err != nil {
		t.Fatalf("RecordAttempt: %v", err)
	}

	respArg, ok := state.queries[0].args[5].Value.(string)
	if !ok || !utf8.ValidString(respArg) || strings.ContainsRune(respArg, 0) {
		t.Fatalf("expected sanitized UTF-8 response_body arg, got %q", respArg)
	}
	errArg, ok := state.queries[0].args[6].Value.(string)
	if !ok || !utf8.ValidString(errArg) || strings.ContainsRune(errArg, 0) {
		t.Fatalf("expected sanitized UTF-8 error_message arg, got %q", errArg)
	}

	attempts, err := store.ListAttempts(context.Background(), "del-1")
	if err != nil || len(attempts) != 1 || attempts[0].ID != "att-1" {
		t.Fatalf("unexpected ListAttempts: %+v err=%v", attempts, err)
	}
}

func TestInboundStoreRecordIfAbsentTxAndPrune(t *testing.T) {
	now := time.Date(2026, 12, 27, 6, 0, 0, 0, time.UTC)
	var calls int
	state := &mockDBState{
		execFn: func(query string, _ []driver.NamedValue, _ bool) (driver.Result, error) {
			if strings.Contains(query, "ON CONFLICT (source, event_id) DO UPDATE") {
				if !strings.Contains(query, "expires_at <= EXCLUDED.received_at") {
					t.Fatalf("expected expiry reclaim condition in ON CONFLICT DO UPDATE: %s", query)
				}
				calls++
				if calls == 1 {
					return driver.RowsAffected(1), nil
				}
				return driver.RowsAffected(0), nil
			}
			return driver.RowsAffected(4), nil
		},
	}

	db := newMockSQLDB(t, state)
	store, _ := New(db)

	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	defer func() { _ = tx.Rollback() }()

	inserted, err := store.RecordIfAbsent(core.WithTx(context.Background(), tx), "stripe", "evt_1", now, now.Add(time.Hour))
	if err != nil || !inserted {
		t.Fatalf("first RecordIfAbsent = (%v, %v), want (true, nil)", inserted, err)
	}
	if !state.queries[0].inTx {
		t.Fatal("expected RecordIfAbsent to participate in active tx from context")
	}

	inserted, err = store.RecordIfAbsent(context.Background(), "stripe", "evt_1", now, now.Add(time.Hour))
	if err != nil || inserted {
		t.Fatalf("second RecordIfAbsent = (%v, %v), want (false, nil)", inserted, err)
	}

	deleted, err := store.PruneInbound(context.Background(), now, 100)
	if err != nil || deleted != 4 {
		t.Fatalf("PruneInbound = (%d, %v), want (4, nil)", deleted, err)
	}
}

func TestEndpointMutationsHonorContextTx(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	var sawFailureInTx, sawProbeInTx bool
	state := &mockDBState{
		queryFn: func(_ string, _ []driver.NamedValue, inTx bool) (driver.Rows, error) {
			sawFailureInTx = inTx
			return &mockRows{
				cols: endpointCols(),
				data: [][]driver.Value{{
					"ep-1", "https://example.com/hook", "sec", "", nil,
					[]byte(`["order.paid"]`), "active", int64(1), "closed", nil, nil, "", []byte(`{}`), now, now,
				}},
			}, nil
		},
		execFn: func(_ string, _ []driver.NamedValue, inTx bool) (driver.Result, error) {
			sawProbeInTx = inTx
			return driver.RowsAffected(1), nil
		},
	}
	db := newMockSQLDB(t, state)
	store, _ := New(db)
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	defer func() { _ = tx.Rollback() }()
	txCtx := core.WithTx(context.Background(), tx)
	if _, err := store.RecordEndpointFailure(txCtx, "ep-1", core.FailurePolicy{FailureThreshold: 3, Cooldown: time.Minute}, now); err != nil {
		t.Fatalf("RecordEndpointFailure: %v", err)
	}
	if _, err := store.TryAcquireHalfOpenProbe(txCtx, "ep-1", now, 30*time.Second); err != nil {
		t.Fatalf("TryAcquireHalfOpenProbe: %v", err)
	}
	if !sawFailureInTx || !sawProbeInTx {
		t.Fatalf("expected both RecordEndpointFailure (%v) and TryAcquireHalfOpenProbe (%v) to honor ctx tx", sawFailureInTx, sawProbeInTx)
	}
}
