package postgres

import (
	"context"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/vesforge/webhooks/core"
)

func TestFencedTransitionsFenceOnAttemptsAndReportLeaseLoss(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	state := &mockDBState{
		execFn: func(_ string, args []driver.NamedValue, _ bool) (driver.Result, error) {
			if args[len(args)-1].Value == int64(9) {
				return driver.RowsAffected(0), nil
			}
			return driver.RowsAffected(1), nil
		},
	}
	store, err := New(newMockSQLDB(t, state))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.MarkDeliveredFenced(ctx, "d1", "w1", 1, now); err != nil {
		t.Fatalf("owner MarkDeliveredFenced: %v", err)
	}
	if err := store.MarkRetryFenced(ctx, "d1", "w1", 1, "e", now); err != nil {
		t.Fatalf("owner MarkRetryFenced: %v", err)
	}
	if err := store.RescheduleDeferredFenced(ctx, "d1", "w1", 1, "r", now); err != nil {
		t.Fatalf("owner RescheduleDeferredFenced: %v", err)
	}
	if err := store.MarkDeadFenced(ctx, "d1", "w1", 1, "e"); err != nil {
		t.Fatalf("owner MarkDeadFenced: %v", err)
	}
	for _, q := range state.queries {
		if !strings.Contains(q.query, "AND attempts = $") || !strings.Contains(q.query, "locked_by = $") {
			t.Fatalf("query is not fenced on attempts and locked_by: %s", q.query)
		}
	}
	for name, err := range map[string]error{
		"MarkDeliveredFenced":      store.MarkDeliveredFenced(ctx, "d1", "w1", 9, now),
		"MarkRetryFenced":          store.MarkRetryFenced(ctx, "d1", "w1", 9, "e", now),
		"RescheduleDeferredFenced": store.RescheduleDeferredFenced(ctx, "d1", "w1", 9, "r", now),
		"MarkDeadFenced":           store.MarkDeadFenced(ctx, "d1", "w1", 9, "e"),
	} {
		if !errors.Is(err, core.ErrLeaseLost) {
			t.Fatalf("%s = %v, want ErrLeaseLost", name, err)
		}
	}
	if err := store.MarkDeadFenced(ctx, "d1", "", 1, "e"); !errors.Is(err, core.ErrEmptyWorkerID) {
		t.Fatalf("empty worker = %v", err)
	}
}

func TestResetEndpointFailuresOnlyTouchesClosedCircuit(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	state := &mockDBState{}
	store, _ := New(newMockSQLDB(t, state))
	if err := store.ResetEndpointFailures(ctx, "ep-1", now); err != nil {
		t.Fatalf("ResetEndpointFailures: %v", err)
	}
	q := state.queries[0].query
	if !strings.Contains(q, "circuit_state = 'closed'") || strings.Contains(q, "SET circuit_state") {
		t.Fatalf("reset must be conditional on closed and never change circuit_state: %s", q)
	}
}

func TestReleaseHalfOpenProbeOnlyFromHalfOpen(t *testing.T) {
	state := &mockDBState{}
	store, _ := New(newMockSQLDB(t, state))
	if err := store.ReleaseHalfOpenProbe(context.Background(), "ep-1", time.Now()); err != nil {
		t.Fatal(err)
	}
	q := state.queries[0].query
	if !strings.Contains(q, "circuit_state = 'open'") || !strings.Contains(q, "WHERE id = $1 AND circuit_state = 'half_open'") {
		t.Fatalf("unexpected release SQL: %s", q)
	}
}

func TestClaimBatchSingleStatementAndLeaseGuard(t *testing.T) {
	state := &mockDBState{}
	store, _ := New(newMockSQLDB(t, state))
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	if _, err := store.ClaimBatch(context.Background(), "w", 5, 0, now); !errors.Is(err, core.ErrInvalidLeaseDuration) {
		t.Fatalf("zero lease = %v, want ErrInvalidLeaseDuration", err)
	}
	if _, err := store.ClaimBatch(context.Background(), "w", 5, -time.Second, now); !errors.Is(err, core.ErrInvalidLeaseDuration) {
		t.Fatalf("negative lease = %v", err)
	}
	if len(state.queries) != 0 {
		t.Fatalf("invalid lease must not hit the database, got %d queries", len(state.queries))
	}
	if _, err := store.ClaimBatch(context.Background(), "w", 5, time.Second, now); err != nil {
		t.Fatal(err)
	}
	if len(state.queries) != 1 {
		t.Fatalf("ClaimBatch must claim pending and expired rows in one atomic statement, got %d", len(state.queries))
	}
	q := state.queries[0].query
	if !strings.Contains(q, "status = 'pending'") || !strings.Contains(q, "status = 'processing'") || !strings.Contains(q, "SKIP LOCKED") {
		t.Fatalf("unexpected claim SQL: %s", q)
	}
}

func TestStoreRejectsNULAndOversizedIdentifiers(t *testing.T) {
	ctx := context.Background()
	state := &mockDBState{}
	store, _ := New(newMockSQLDB(t, state))
	if err := store.CreateEndpoint(ctx, core.Endpoint{ID: "a\x00b", URL: "https://example.com"}); !errors.Is(err, core.ErrInvalidEndpoint) {
		t.Fatalf("NUL id = %v", err)
	}
	if err := store.InsertDeliveries(ctx, []core.Delivery{{EndpointID: "ep", EventType: strings.Repeat("e", 300)}}); !errors.Is(err, core.ErrInvalidDelivery) {
		t.Fatalf("long event type = %v", err)
	}
	if _, err := store.RecordIfAbsent(ctx, "", "id", time.Now(), time.Now()); !errors.Is(err, core.ErrInvalidInboundEvent) {
		t.Fatalf("empty source = %v", err)
	}
	if len(state.queries) != 0 {
		t.Fatal("validation failures must not reach the database")
	}
}
