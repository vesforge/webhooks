package mysql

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
	now := time.Date(2026, 12, 28, 12, 0, 0, 123456789, time.UTC)
	var sawFence bool
	var lastTime driver.Value
	state := &mockDBState{
		execFn: func(query string, args []driver.NamedValue, _ bool) (driver.Result, error) {
			if strings.Contains(query, "AND attempts = ?") {
				sawFence = true
			}
			if t0, ok := args[0].Value.(time.Time); ok {
				lastTime = t0
			}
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
	if !sawFence {
		t.Fatal("expected attempts fence in SQL")
	}
	if got, ok := lastTime.(time.Time); !ok || got.Nanosecond()%1000 != 0 {
		t.Fatalf("expected microsecond-truncated timestamp, got %v", lastTime)
	}
	if err := store.MarkRetryFenced(ctx, "d1", "w1", 9, "x", now); !errors.Is(err, core.ErrLeaseLost) {
		t.Fatalf("MarkRetryFenced = %v, want ErrLeaseLost", err)
	}
	if err := store.RescheduleDeferredFenced(ctx, "d1", "w1", 9, "x", now); !errors.Is(err, core.ErrLeaseLost) {
		t.Fatalf("RescheduleDeferredFenced = %v, want ErrLeaseLost", err)
	}
	if err := store.MarkDeadFenced(ctx, "d1", "w1", 9, "x"); !errors.Is(err, core.ErrLeaseLost) {
		t.Fatalf("MarkDeadFenced = %v, want ErrLeaseLost", err)
	}
}

func TestResetEndpointFailuresAndReleaseProbeMySQL(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 12, 0, 0, 123456789, time.UTC)
	state := &mockDBState{}
	store, err := New(newMockSQLDB(t, state))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ResetEndpointFailures(ctx, "ep-1", now); err != nil {
		t.Fatalf("ResetEndpointFailures: %v", err)
	}
	q := state.queries[0]
	if !strings.Contains(q.query, "circuit_state = 'closed'") || strings.Contains(q.query, "SET circuit_state") {
		t.Fatalf("reset must be conditional on closed and never change circuit_state: %s", q.query)
	}
	if ts, ok := q.args[0].Value.(time.Time); !ok || ts.Nanosecond()%1000 != 0 {
		t.Fatalf("expected microsecond-truncated updated_at, got %v", q.args[0].Value)
	}
	if err := store.ResetEndpointFailures(ctx, "", now); !errors.Is(err, core.ErrEmptyEndpointID) {
		t.Fatalf("empty id = %v", err)
	}

	if err := store.ReleaseHalfOpenProbe(ctx, "ep-1", now); err != nil {
		t.Fatal(err)
	}
	rq := state.queries[1].query
	if !strings.Contains(rq, "circuit_state = 'open'") || !strings.Contains(rq, "circuit_state = 'half_open'") {
		t.Fatalf("unexpected release SQL: %s", rq)
	}
}

func TestClaimBatchLeaseGuardAndValidationMySQL(t *testing.T) {
	ctx := context.Background()
	state := &mockDBState{}
	store, _ := New(newMockSQLDB(t, state))
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	if _, err := store.ClaimBatch(ctx, "w", 5, 0, now); !errors.Is(err, core.ErrInvalidLeaseDuration) {
		t.Fatalf("zero lease = %v", err)
	}
	if err := store.CreateEndpoint(ctx, core.Endpoint{ID: "a\x00", URL: "https://example.com"}); !errors.Is(err, core.ErrInvalidEndpoint) {
		t.Fatalf("NUL id = %v", err)
	}
	if err := store.InsertDeliveries(ctx, []core.Delivery{{EventType: "e"}}); !errors.Is(err, core.ErrInvalidDelivery) {
		t.Fatalf("missing endpoint id = %v", err)
	}
	if len(state.queries) != 0 {
		t.Fatal("rejected calls must not reach the database")
	}
}
