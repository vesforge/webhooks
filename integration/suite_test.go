package integration

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vesforge/webhooks/core"
	"github.com/vesforge/webhooks/inbound"
	"github.com/vesforge/webhooks/outbound"
)

type manualClock struct {
	mu  sync.RWMutex
	now time.Time
}

func newManualClock(t time.Time) *manualClock {
	return &manualClock{now: t.UTC().Truncate(time.Microsecond)}
}

func (c *manualClock) Now() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.now
}

func (c *manualClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t.UTC().Truncate(time.Microsecond)
}

func (c *manualClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d).UTC().Truncate(time.Microsecond)
}

func testSecret() string {
	return "whsec_" + base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
}

func runWebhooksIntegrationSuite(
	t *testing.T,
	db *sql.DB,
	store core.Store,
	reset func(t *testing.T),
) {
	t.Helper()
	ctx := context.Background()
	reader := store
	secret := testSecret()

	t.Run("TxRollbackAndCommit", func(t *testing.T) {
		reset(t)
		clk := newManualClock(time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC))

		verifier, err := inbound.NewStandardWebhooks([]string{secret}, inbound.WithClock(clk))
		if err != nil {
			t.Fatalf("NewStandardWebhooks: %v", err)
		}

		type capturedReq struct {
			event        inbound.VerifiedEvent
			customHeader string
		}
		var (
			mu       sync.Mutex
			captured []capturedReq
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ev, verifyErr := verifier.VerifyRequest(w, r)
			if verifyErr != nil {
				http.Error(w, verifyErr.Error(), http.StatusUnauthorized)
				return
			}
			mu.Lock()
			captured = append(captured, capturedReq{
				event:        ev,
				customHeader: r.Header.Get("X-Custom"),
			})
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("accepted"))
		}))
		defer srv.Close()

		ep := core.Endpoint{
			ID:         "ep-tx",
			URL:        srv.URL,
			Secret:     secret,
			EventTypes: []string{"order.paid"},
			Status:     core.EndpointActive,
			CreatedAt:  clk.Now(),
			UpdatedAt:  clk.Now(),
		}
		if err := store.CreateEndpoint(ctx, ep); err != nil {
			t.Fatalf("CreateEndpoint: %v", err)
		}

		disp, err := outbound.NewDispatcher(
			store,
			outbound.WithWorkerID("worker-tx"),
			outbound.WithClock(clk),
			outbound.WithAllowHTTP(true),
			outbound.WithAllowLoopbackForTesting(true),
		)
		if err != nil {
			t.Fatalf("NewDispatcher: %v", err)
		}

		// Rolled-back transaction must not persist any deliveries.
		txRollback, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("BeginTx rollback: %v", err)
		}
		rollbackIDs, err := outbound.Enqueue(
			core.WithTx(ctx, txRollback),
			store,
			outbound.EnqueueRequest{
				EventType: "order.paid",
				Payload:   []byte(`{"order":"rolled-back"}`),
			},
			outbound.WithClock(clk),
		)
		if err != nil {
			_ = txRollback.Rollback()
			t.Fatalf("Enqueue inside rollback tx: %v", err)
		}
		if len(rollbackIDs) != 1 {
			_ = txRollback.Rollback()
			t.Fatalf("expected 1 enqueued id before rollback, got %d", len(rollbackIDs))
		}
		if err := txRollback.Rollback(); err != nil {
			t.Fatalf("Rollback: %v", err)
		}

		if _, err := reader.GetDelivery(ctx, rollbackIDs[0]); !errors.Is(err, core.ErrDeliveryNotFound) {
			t.Fatalf("expected ErrDeliveryNotFound after rollback, got %v", err)
		}
		n, err := disp.PollOnce(ctx)
		if err != nil {
			t.Fatalf("PollOnce after rollback: %v", err)
		}
		if n != 0 {
			t.Fatalf("expected 0 deliveries claimed after rollback, got %d", n)
		}

		// Committed transaction must persist delivery and dispatch it cleanly.
		txCommit, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatalf("BeginTx commit: %v", err)
		}
		commitIDs, err := outbound.Enqueue(
			core.WithTx(ctx, txCommit),
			store,
			outbound.EnqueueRequest{
				EventType: "order.paid",
				Payload:   []byte(`{"order":"committed"}`),
				Headers: map[string]string{
					"X-Custom":          "trace-42",
					"Webhook-Signature": "v1,spoofed",
				},
			},
			outbound.WithClock(clk),
		)
		if err != nil {
			_ = txCommit.Rollback()
			t.Fatalf("Enqueue inside commit tx: %v", err)
		}
		if err := txCommit.Commit(); err != nil {
			t.Fatalf("Commit: %v", err)
		}
		if len(commitIDs) != 1 {
			t.Fatalf("expected 1 committed id, got %d", len(commitIDs))
		}

		n, err = disp.PollOnce(ctx)
		if err != nil {
			t.Fatalf("PollOnce after commit: %v", err)
		}
		if n != 1 {
			t.Fatalf("expected 1 delivery claimed after commit, got %d", n)
		}

		mu.Lock()
		gotCount := len(captured)
		var got capturedReq
		if gotCount == 1 {
			got = captured[0]
		}
		mu.Unlock()

		if gotCount != 1 {
			t.Fatalf("expected 1 HTTP delivery, got %d", gotCount)
		}
		if got.event.ID != commitIDs[0] || string(got.event.Body) != `{"order":"committed"}` || got.customHeader != "trace-42" {
			t.Fatalf("unexpected delivered event: %+v", got)
		}

		del, err := reader.GetDelivery(ctx, commitIDs[0])
		if err != nil {
			t.Fatalf("GetDelivery: %v", err)
		}
		if del.Status != core.DeliveryDelivered || del.Attempts != 1 || del.DeliveredAt == nil {
			t.Fatalf("unexpected delivery state: %+v", del)
		}

		attempts, err := store.ListAttempts(ctx, commitIDs[0])
		if err != nil {
			t.Fatalf("ListAttempts: %v", err)
		}
		if len(attempts) != 1 || attempts[0].StatusCode != http.StatusOK || attempts[0].ResponseBody != "accepted" {
			t.Fatalf("unexpected attempts: %+v", attempts)
		}
	})

	t.Run("SkipLockedMultiWorker", func(t *testing.T) {
		reset(t)
		clk := newManualClock(time.Date(2026, 12, 27, 13, 0, 0, 0, time.UTC))

		verifier, err := inbound.NewStandardWebhooks([]string{secret}, inbound.WithClock(clk))
		if err != nil {
			t.Fatalf("NewStandardWebhooks: %v", err)
		}

		var (
			mu       sync.Mutex
			received = make(map[string]int)
			total    atomic.Int32
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ev, verifyErr := verifier.VerifyRequest(w, r)
			if verifyErr != nil {
				http.Error(w, verifyErr.Error(), http.StatusUnauthorized)
				return
			}
			mu.Lock()
			received[ev.ID]++
			mu.Unlock()
			total.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		ep := core.Endpoint{
			ID:        "ep-multi",
			URL:       srv.URL,
			Secret:    secret,
			Status:    core.EndpointActive,
			CreatedAt: clk.Now(),
			UpdatedAt: clk.Now(),
		}
		if err := store.CreateEndpoint(ctx, ep); err != nil {
			t.Fatalf("CreateEndpoint: %v", err)
		}

		const totalDeliveries = 50
		expectedIDs := make([]string, 0, totalDeliveries)
		for i := range totalDeliveries {
			ids, err := outbound.Enqueue(ctx, store, outbound.EnqueueRequest{
				EventType:  "item.created",
				EndpointID: ep.ID,
				Payload:    []byte(fmt.Sprintf(`{"seq":%d}`, i)),
			}, outbound.WithClock(clk))
			if err != nil {
				t.Fatalf("Enqueue %d: %v", i, err)
			}
			expectedIDs = append(expectedIDs, ids...)
		}

		const workers = 5
		runCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()

		var wg sync.WaitGroup
		errs := make(chan error, workers)
		for i := range workers {
			disp, err := outbound.NewDispatcher(
				store,
				outbound.WithWorkerID(fmt.Sprintf("worker-%d", i)),
				outbound.WithBatchSize(5),
				outbound.WithPollInterval(10*time.Millisecond),
				outbound.WithLeaseDuration(10*time.Second),
				outbound.WithClock(clk),
				outbound.WithAllowHTTP(true),
				outbound.WithAllowLoopbackForTesting(true),
			)
			if err != nil {
				t.Fatalf("NewDispatcher %d: %v", i, err)
			}
			wg.Add(1)
			go func(d *outbound.Dispatcher) {
				defer wg.Done()
				if runErr := d.Run(runCtx); runErr != nil && !errors.Is(runErr, context.Canceled) {
					errs <- runErr
				}
			}(disp)
		}

		deadline := time.Now().Add(15 * time.Second)
		for {
			delivered, listErr := reader.ListDeliveries(ctx, core.DeliveryFilter{
				EndpointID: ep.ID,
				Status:     core.DeliveryDelivered,
			})
			if listErr != nil {
				cancel()
				wg.Wait()
				t.Fatalf("ListDeliveries: %v", listErr)
			}
			if len(delivered) == totalDeliveries {
				break
			}
			if time.Now().After(deadline) {
				cancel()
				wg.Wait()
				t.Fatalf("timed out waiting for %d deliveries; got %d delivered, %d HTTP hits", totalDeliveries, len(delivered), total.Load())
			}
			time.Sleep(15 * time.Millisecond)
		}

		cancel()
		wg.Wait()
		close(errs)
		for runErr := range errs {
			t.Fatalf("worker Run error: %v", runErr)
		}

		if gotTotal := total.Load(); gotTotal != totalDeliveries {
			t.Fatalf("expected %d total HTTP deliveries, got %d", totalDeliveries, gotTotal)
		}

		mu.Lock()
		defer mu.Unlock()
		if len(received) != totalDeliveries {
			t.Fatalf("expected %d unique delivered IDs, got %d", totalDeliveries, len(received))
		}
		for _, id := range expectedIDs {
			if received[id] != 1 {
				t.Fatalf("expected delivery %s count=1, got %d", id, received[id])
			}
		}
	})

	t.Run("RetriesCircuitBreakerAndDLQ", func(t *testing.T) {
		reset(t)
		base := time.Date(2026, 12, 27, 14, 0, 0, 0, time.UTC)
		clk := newManualClock(base.Add(10 * time.Millisecond))

		var (
			failTarget atomic.Bool
			httpHits   atomic.Int32
		)
		failTarget.Store(true)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			httpHits.Add(1)
			if failTarget.Load() {
				http.Error(w, "downstream error", http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("recovered"))
		}))
		defer srv.Close()

		ep := core.Endpoint{
			ID:        "ep-cb",
			URL:       srv.URL,
			Secret:    secret,
			Status:    core.EndpointActive,
			CreatedAt: clk.Now(),
			UpdatedAt: clk.Now(),
		}
		if err := store.CreateEndpoint(ctx, ep); err != nil {
			t.Fatalf("CreateEndpoint: %v", err)
		}

		disp, err := outbound.NewDispatcher(
			store,
			outbound.WithWorkerID("worker-cb"),
			outbound.WithConcurrency(1),
			outbound.WithClock(clk),
			outbound.WithDefaultMaxAttempts(5),
			outbound.WithBackoff(1*time.Second, 10*time.Second),
			outbound.WithJitterFraction(0),
			outbound.WithCircuitBreaker(2, 30*time.Second),
			outbound.WithAllowHTTP(true),
			outbound.WithAllowLoopbackForTesting(true),
		)
		if err != nil {
			t.Fatalf("NewDispatcher: %v", err)
		}

		var cbIDs []string
		for i := range 3 {
			ids, err := outbound.Enqueue(ctx, store, outbound.EnqueueRequest{
				EventType:   "invoice.failed",
				EndpointID:  ep.ID,
				Payload:     []byte(fmt.Sprintf(`{"idx":%d}`, i)),
				AvailableAt: base.Add(time.Duration(i+1) * time.Millisecond),
			}, outbound.WithClock(clk))
			if err != nil {
				t.Fatalf("Enqueue %d: %v", i, err)
			}
			cbIDs = append(cbIDs, ids[0])
		}

		// First PollOnce: d0 and d1 fail and trip the circuit breaker (threshold=2);
		// d2 sees the open circuit and is deferred without burning an attempt.
		n, err := disp.PollOnce(ctx)
		if err != nil {
			t.Fatalf("PollOnce trip: %v", err)
		}
		if n != 3 {
			t.Fatalf("expected 3 deliveries claimed, got %d", n)
		}
		if got := httpHits.Load(); got != 2 {
			t.Fatalf("expected 2 HTTP hits before circuit opened, got %d", got)
		}

		gotEp, err := store.GetEndpoint(ctx, ep.ID)
		if err != nil {
			t.Fatalf("GetEndpoint: %v", err)
		}
		if gotEp.CircuitState != core.CircuitOpen || gotEp.ConsecutiveFailures != 2 {
			t.Fatalf("expected open circuit with 2 consecutive failures, got %+v", gotEp)
		}

		d2AfterTrip, err := reader.GetDelivery(ctx, cbIDs[2])
		if err != nil {
			t.Fatalf("GetDelivery d2: %v", err)
		}
		if d2AfterTrip.Status != core.DeliveryPending || d2AfterTrip.Attempts != 0 || d2AfterTrip.LastError != "circuit open" {
			t.Fatalf("expected d2 deferred without burning attempt, got %+v", d2AfterTrip)
		}
		d2Attempts, err := store.ListAttempts(ctx, cbIDs[2])
		if err != nil {
			t.Fatalf("ListAttempts d2: %v", err)
		}
		if len(d2Attempts) != 0 {
			t.Fatalf("expected 0 recorded attempts for deferred d2, got %d", len(d2Attempts))
		}

		// During cooldown, d0 and d1 become ready for retry at +1s, but PollOnce defers them
		// without hitting the target or burning attempts.
		clk.Advance(2 * time.Second)
		n, err = disp.PollOnce(ctx)
		if err != nil {
			t.Fatalf("PollOnce during cooldown: %v", err)
		}
		if n != 2 {
			t.Fatalf("expected 2 retry deliveries claimed during cooldown, got %d", n)
		}
		if got := httpHits.Load(); got != 2 {
			t.Fatalf("expected HTTP hits to remain 2 during cooldown, got %d", got)
		}
		for _, id := range cbIDs[:2] {
			d, getErr := reader.GetDelivery(ctx, id)
			if getErr != nil {
				t.Fatalf("GetDelivery %s: %v", id, getErr)
			}
			if d.Status != core.DeliveryPending || d.Attempts != 1 {
				t.Fatalf("expected deferred delivery %s pending with attempts=1, got %+v", id, d)
			}
		}

		// Recover target, advance past cooldown, and verify half-open probe closes circuit and delivers all 3.
		failTarget.Store(false)
		clk.Advance(30 * time.Second)

		n, err = disp.PollOnce(ctx)
		if err != nil {
			t.Fatalf("PollOnce recovery: %v", err)
		}
		if n != 3 {
			t.Fatalf("expected 3 deliveries claimed after cooldown, got %d", n)
		}
		if got := httpHits.Load(); got != 5 {
			t.Fatalf("expected 5 total HTTP hits after recovery, got %d", got)
		}

		recoveredEp, err := store.GetEndpoint(ctx, ep.ID)
		if err != nil {
			t.Fatalf("GetEndpoint after recovery: %v", err)
		}
		if recoveredEp.CircuitState != core.CircuitClosed || recoveredEp.ConsecutiveFailures != 0 {
			t.Fatalf("expected closed circuit with 0 failures after recovery, got %+v", recoveredEp)
		}
		for _, id := range cbIDs {
			d, getErr := reader.GetDelivery(ctx, id)
			if getErr != nil {
				t.Fatalf("GetDelivery %s: %v", id, getErr)
			}
			if d.Status != core.DeliveryDelivered {
				t.Fatalf("expected delivery %s delivered, got %+v", id, d)
			}
		}

		// Part B: exhaust MaxAttempts -> dead, then Replay succeeds once target recovers.
		failTarget.Store(true)
		deadIDs, err := outbound.Enqueue(ctx, store, outbound.EnqueueRequest{
			EventType:   "invoice.dead",
			EndpointID:  ep.ID,
			Payload:     []byte(`{"dead":true}`),
			MaxAttempts: 2,
		}, outbound.WithClock(clk))
		if err != nil {
			t.Fatalf("Enqueue dead: %v", err)
		}
		deadID := deadIDs[0]

		if n, err := disp.PollOnce(ctx); err != nil || n != 1 {
			t.Fatalf("PollOnce dead attempt 1: n=%d err=%v", n, err)
		}
		clk.Advance(2 * time.Second)
		if n, err := disp.PollOnce(ctx); err != nil || n != 1 {
			t.Fatalf("PollOnce dead attempt 2: n=%d err=%v", n, err)
		}

		deadDel, err := reader.GetDelivery(ctx, deadID)
		if err != nil {
			t.Fatalf("GetDelivery dead: %v", err)
		}
		if deadDel.Status != core.DeliveryDead || deadDel.Attempts != 2 {
			t.Fatalf("expected dead delivery with 2 attempts, got %+v", deadDel)
		}
		deadAttempts, err := store.ListAttempts(ctx, deadID)
		if err != nil {
			t.Fatalf("ListAttempts dead: %v", err)
		}
		if len(deadAttempts) != 2 || deadAttempts[0].StatusCode != 500 || deadAttempts[1].StatusCode != 500 {
			t.Fatalf("expected 2 failed attempts for dead delivery, got %+v", deadAttempts)
		}

		failTarget.Store(false)
		clk.Advance(35 * time.Second)

		if err := disp.Replay(ctx, deadID); err != nil {
			t.Fatalf("Replay: %v", err)
		}
		replayed, err := reader.GetDelivery(ctx, deadID)
		if err != nil {
			t.Fatalf("GetDelivery after Replay: %v", err)
		}
		if replayed.Status != core.DeliveryPending || replayed.Attempts != 0 {
			t.Fatalf("expected replayed delivery pending with attempts=0, got %+v", replayed)
		}

		if n, err := disp.PollOnce(ctx); err != nil || n != 1 {
			t.Fatalf("PollOnce after Replay: n=%d err=%v", n, err)
		}
		deliveredAfterReplay, err := reader.GetDelivery(ctx, deadID)
		if err != nil {
			t.Fatalf("GetDelivery after replay poll: %v", err)
		}
		if deliveredAfterReplay.Status != core.DeliveryDelivered || deliveredAfterReplay.Attempts != 1 {
			t.Fatalf("expected delivered after replay, got %+v", deliveredAfterReplay)
		}
		attemptsAfterReplay, err := store.ListAttempts(ctx, deadID)
		if err != nil {
			t.Fatalf("ListAttempts after replay: %v", err)
		}
		if len(attemptsAfterReplay) != 3 || attemptsAfterReplay[2].StatusCode != http.StatusOK {
			t.Fatalf("expected 3rd attempt 200 OK after replay, got %+v", attemptsAfterReplay)
		}
	})

	t.Run("InboundDedupConcurrency", func(t *testing.T) {
		reset(t)
		t0 := time.Date(2026, 12, 27, 15, 0, 0, 0, time.UTC)

		dedup, err := inbound.NewStoreDeduplicator(store)
		if err != nil {
			t.Fatalf("NewStoreDeduplicator: %v", err)
		}

		const goroutines = 10
		start := make(chan struct{})
		results := make([]bool, goroutines)
		errs := make([]error, goroutines)

		var wg sync.WaitGroup
		wg.Add(goroutines)
		for i := range goroutines {
			go func(idx int) {
				defer wg.Done()
				<-start
				results[idx], errs[idx] = dedup.RecordIfAbsent(
					ctx,
					"stripe",
					"evt_concurrent_1",
					t0,
					t0.Add(10*time.Second),
				)
			}(i)
		}
		close(start)
		wg.Wait()

		var trueCount, falseCount int
		for i := range goroutines {
			if errs[i] != nil {
				t.Fatalf("goroutine %d RecordIfAbsent error: %v", i, errs[i])
			}
			if results[i] {
				trueCount++
			} else {
				falseCount++
			}
		}
		if trueCount != 1 || falseCount != goroutines-1 {
			t.Fatalf("expected 1 true and %d false, got true=%d false=%d", goroutines-1, trueCount, falseCount)
		}

		// Expired TTL must be reclaimable.
		reclaimed, err := dedup.RecordIfAbsent(
			ctx,
			"stripe",
			"evt_concurrent_1",
			t0.Add(11*time.Second),
			t0.Add(30*time.Second),
		)
		if err != nil {
			t.Fatalf("RecordIfAbsent expired reclaim: %v", err)
		}
		if !reclaimed {
			t.Fatalf("expected expired inbound event to be reclaimed")
		}

		// End-to-end Verifier integration with StoreDeduplicator.
		clk := newManualClock(t0)
		verifier, err := inbound.NewStandardWebhooks(
			[]string{secret},
			inbound.WithClock(clk),
			inbound.WithDeduplicator(dedup, inbound.WithDedupSource("standard"), inbound.WithDedupTTL(time.Minute)),
		)
		if err != nil {
			t.Fatalf("NewStandardWebhooks: %v", err)
		}

		payload := []byte(`{"id":"evt_v1"}`)
		headers, err := outbound.SignStandardWebhooks("msg_dedup_1", t0, payload, secret)
		if err != nil {
			t.Fatalf("SignStandardWebhooks: %v", err)
		}
		if _, err := verifier.Verify(ctx, headers, payload); err != nil {
			t.Fatalf("first Verify failed: %v", err)
		}
		if _, err := verifier.Verify(ctx, headers, payload); !errors.Is(err, inbound.ErrDuplicateWebhook) {
			t.Fatalf("expected ErrDuplicateWebhook on replay, got %v", err)
		}
	})

	t.Run("PruneDeliveriesAndInbound", func(t *testing.T) {
		reset(t)
		t0 := time.Date(2026, 12, 27, 16, 0, 0, 0, time.UTC)
		clk := newManualClock(t0)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}))
		defer srv.Close()

		ep := core.Endpoint{
			ID:        "ep-prune",
			URL:       srv.URL,
			Secret:    secret,
			Status:    core.EndpointActive,
			CreatedAt: t0,
			UpdatedAt: t0,
		}
		if err := store.CreateEndpoint(ctx, ep); err != nil {
			t.Fatalf("CreateEndpoint: %v", err)
		}

		disp, err := outbound.NewDispatcher(
			store,
			outbound.WithWorkerID("worker-prune"),
			outbound.WithClock(clk),
			outbound.WithAllowHTTP(true),
			outbound.WithAllowLoopbackForTesting(true),
		)
		if err != nil {
			t.Fatalf("NewDispatcher: %v", err)
		}

		// Deliver old event at t0.
		oldIDs, err := outbound.Enqueue(ctx, store, outbound.EnqueueRequest{
			EventType:  "prune.old",
			EndpointID: ep.ID,
			Payload:    []byte(`{"age":"old"}`),
		}, outbound.WithClock(clk))
		if err != nil {
			t.Fatalf("Enqueue old: %v", err)
		}
		if n, err := disp.PollOnce(ctx); err != nil || n != 1 {
			t.Fatalf("PollOnce old: n=%d err=%v", n, err)
		}

		// Deliver fresh event at t0 + 48h.
		clk.Set(t0.Add(48 * time.Hour))
		newIDs, err := outbound.Enqueue(ctx, store, outbound.EnqueueRequest{
			EventType:  "prune.new",
			EndpointID: ep.ID,
			Payload:    []byte(`{"age":"new"}`),
		}, outbound.WithClock(clk))
		if err != nil {
			t.Fatalf("Enqueue new: %v", err)
		}
		if n, err := disp.PollOnce(ctx); err != nil || n != 1 {
			t.Fatalf("PollOnce new: n=%d err=%v", n, err)
		}

		// Record one expired and one active inbound marker.
		ok, err := store.RecordIfAbsent(ctx, "github", "evt_old", t0, t0.Add(1*time.Hour))
		if err != nil || !ok {
			t.Fatalf("RecordIfAbsent old: ok=%v err=%v", ok, err)
		}
		ok, err = store.RecordIfAbsent(ctx, "github", "evt_new", t0.Add(48*time.Hour), t0.Add(72*time.Hour))
		if err != nil || !ok {
			t.Fatalf("RecordIfAbsent new: ok=%v err=%v", ok, err)
		}

		// Prune everything older than 24h relative to t0 + 48h (cutoff = t0 + 24h).
		res, err := disp.Prune(ctx, 24*time.Hour, 100)
		if err != nil {
			t.Fatalf("Prune: %v", err)
		}
		if res.Deliveries != 1 || res.Inbound != 1 {
			t.Fatalf("expected Prune{Deliveries:1, Inbound:1}, got %+v", res)
		}

		if _, err := reader.GetDelivery(ctx, oldIDs[0]); !errors.Is(err, core.ErrDeliveryNotFound) {
			t.Fatalf("expected old delivery to be pruned, got %v", err)
		}
		oldAttempts, err := store.ListAttempts(ctx, oldIDs[0])
		if err != nil {
			t.Fatalf("ListAttempts old: %v", err)
		}
		if len(oldAttempts) != 0 {
			t.Fatalf("expected old delivery attempts to be pruned, got %d", len(oldAttempts))
		}

		if _, err := reader.GetDelivery(ctx, newIDs[0]); err != nil {
			t.Fatalf("expected new delivery to remain, got %v", err)
		}
		newAttempts, err := store.ListAttempts(ctx, newIDs[0])
		if err != nil {
			t.Fatalf("ListAttempts new: %v", err)
		}
		if len(newAttempts) != 1 {
			t.Fatalf("expected new delivery attempt to remain, got %d", len(newAttempts))
		}

		// evt_old was pruned (re-inserts as true), evt_new remains active (returns false).
		readdedOld, err := store.RecordIfAbsent(ctx, "github", "evt_old", t0.Add(48*time.Hour), t0.Add(60*time.Hour))
		if err != nil || !readdedOld {
			t.Fatalf("expected pruned evt_old to insert cleanly, got ok=%v err=%v", readdedOld, err)
		}
		dupNew, err := store.RecordIfAbsent(ctx, "github", "evt_new", t0.Add(48*time.Hour), t0.Add(60*time.Hour))
		if err != nil || dupNew {
			t.Fatalf("expected retained evt_new to remain deduplicated, got ok=%v err=%v", dupNew, err)
		}
	})

	t.Run("InsertDeliveriesWithNilPayload", func(t *testing.T) {
		reset(t)
		now := time.Now().UTC().Truncate(time.Microsecond)
		if err := store.CreateEndpoint(ctx, core.Endpoint{
			ID:           "ep-nil-payload",
			URL:          "https://example.com/hook",
			Secret:       secret,
			EventTypes:   []string{"ping"},
			Status:       core.EndpointActive,
			CircuitState: core.CircuitClosed,
			CreatedAt:    now,
			UpdatedAt:    now,
		}); err != nil {
			t.Fatalf("CreateEndpoint: %v", err)
		}
		if err := store.InsertDeliveries(ctx, []core.Delivery{{
			ID:          "del-nil-payload",
			EndpointID:  "ep-nil-payload",
			EventType:   "ping",
			Payload:     nil,
			Status:      core.DeliveryPending,
			MaxAttempts: 3,
			AvailableAt: now,
			CreatedAt:   now,
		}}); err != nil {
			t.Fatalf("InsertDeliveries with nil Payload failed: %v", err)
		}
		ids, err := outbound.Enqueue(ctx, store, outbound.EnqueueRequest{
			EndpointID: "ep-nil-payload",
			EventType:  "ping",
			Payload:    nil,
		})
		if err != nil || len(ids) != 1 {
			t.Fatalf("Enqueue with nil Payload failed: ids=%v err=%v", ids, err)
		}
	})

	t.Run("FencedTransitionsProbesAtomicClaimAndMigrateRerun", func(t *testing.T) {
		reset(t)
		now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

		// Verify Migrate idempotency and concurrency safety when supported by the store.
		if migrator, ok := store.(interface{ Migrate(context.Context) error }); ok {
			var wg sync.WaitGroup
			migErrs := make(chan error, 4)
			for range 4 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if err := migrator.Migrate(ctx); err != nil {
						migErrs <- err
					}
				}()
			}
			wg.Wait()
			close(migErrs)
			for err := range migErrs {
				t.Fatalf("concurrent Migrate failed: %v", err)
			}
		}

		// Input validation rejects NUL / oversized IDs before hitting SQL.
		if err := store.CreateEndpoint(ctx, core.Endpoint{ID: "bad\x00id", URL: "https://example.com"}); !errors.Is(err, core.ErrInvalidEndpoint) {
			t.Fatalf("CreateEndpoint NUL = %v, want ErrInvalidEndpoint", err)
		}
		if _, err := store.ClaimBatch(ctx, "w1", 5, 0, now); !errors.Is(err, core.ErrInvalidLeaseDuration) {
			t.Fatalf("ClaimBatch zero lease = %v, want ErrInvalidLeaseDuration", err)
		}

		ep := core.Endpoint{
			ID:           "ep-fenced",
			URL:          "https://example.com/hook",
			Secret:       secret,
			Status:       core.EndpointActive,
			CircuitState: core.CircuitClosed,
			CreatedAt:    now,
			UpdatedAt:    now,
		}
		if err := store.CreateEndpoint(ctx, ep); err != nil {
			t.Fatalf("CreateEndpoint: %v", err)
		}

		// Seed 1 pending and 1 expired processing delivery to verify pending-first atomic ClaimBatch.
		expiredAt := now.Add(-10 * time.Second)
		if err := store.InsertDeliveries(ctx, []core.Delivery{
			{
				ID:          "del-expired",
				EndpointID:  ep.ID,
				EventType:   "evt.exp",
				Payload:     []byte(`{}`),
				Status:      core.DeliveryProcessing,
				Attempts:    1,
				MaxAttempts: 5,
				AvailableAt: now.Add(-20 * time.Second),
				LockedUntil: &expiredAt,
				LockedBy:    "old-worker",
				CreatedAt:   now.Add(-20 * time.Second),
			},
			{
				ID:          "del-pending",
				EndpointID:  ep.ID,
				EventType:   "evt.pend",
				Payload:     []byte(`{}`),
				Status:      core.DeliveryPending,
				Attempts:    0,
				MaxAttempts: 5,
				AvailableAt: now.Add(-5 * time.Second),
				CreatedAt:   now.Add(-5 * time.Second),
			},
		}); err != nil {
			t.Fatalf("InsertDeliveries: %v", err)
		}

		// Limit 1 must pick pending first; next claim picks the expired processing lease.
		first, err := store.ClaimBatch(ctx, "w1", 1, 30*time.Second, now)
		if err != nil || len(first) != 1 || first[0].ID != "del-pending" || first[0].Attempts != 1 {
			t.Fatalf("pending-first ClaimBatch = (%+v, %v), want del-pending attempt 1", first, err)
		}
		second, err := store.ClaimBatch(ctx, "w1", 2, 30*time.Second, now)
		if err != nil || len(second) != 1 || second[0].ID != "del-expired" || second[0].Attempts != 2 {
			t.Fatalf("expired ClaimBatch = (%+v, %v), want del-expired attempt 2", second, err)
		}

		// Fenced transitions reject stale worker/attempts with ErrLeaseLost.
		fs, ok := store.(core.FencedDeliveryStore)
		if !ok {
			t.Fatal("store must implement core.FencedDeliveryStore")
		}
		reclaimed, err := store.ClaimBatch(ctx, "w2", 5, 30*time.Second, now.Add(time.Minute))
		if err != nil || len(reclaimed) != 2 {
			t.Fatalf("reclaim ClaimBatch = (%d, %v), want 2", len(reclaimed), err)
		}
		if err := fs.MarkDeliveredFenced(ctx, "del-pending", "w1", 1, now.Add(time.Minute)); !errors.Is(err, core.ErrLeaseLost) {
			t.Fatalf("stale worker MarkDeliveredFenced = %v, want ErrLeaseLost", err)
		}
		if err := fs.MarkRetryFenced(ctx, "del-pending", "w2", 1, "stale", now.Add(2*time.Minute)); !errors.Is(err, core.ErrLeaseLost) {
			t.Fatalf("stale attempt MarkRetryFenced = %v, want ErrLeaseLost", err)
		}
		if err := fs.RescheduleDeferredFenced(ctx, "del-pending", "w2", 2, "defer", now.Add(2*time.Minute)); err != nil {
			t.Fatalf("owner RescheduleDeferredFenced: %v", err)
		}
		if err := fs.MarkDeadFenced(ctx, "del-expired", "w2", 3, "dead"); err != nil {
			t.Fatalf("owner MarkDeadFenced: %v", err)
		}

		// ReplayDeadByEndpoint with unlimited limit <= 0 replays the dead delivery.
		replayed, err := store.ReplayDeadByEndpoint(ctx, "", 0, now.Add(2*time.Minute))
		if err != nil || replayed != 1 {
			t.Fatalf("ReplayDeadByEndpoint(all, 0) = (%d, %v), want (1, nil)", replayed, err)
		}

		// ResetEndpointFailures zeroes failures only while closed.
		resetter, ok := store.(core.EndpointFailureResetter)
		if !ok {
			t.Fatal("store must implement core.EndpointFailureResetter")
		}
		if _, err := store.RecordEndpointFailure(ctx, ep.ID, core.FailurePolicy{FailureThreshold: 3, Cooldown: time.Minute}, now); err != nil {
			t.Fatalf("RecordEndpointFailure 1: %v", err)
		}
		if err := resetter.ResetEndpointFailures(ctx, ep.ID, now.Add(time.Second)); err != nil {
			t.Fatalf("ResetEndpointFailures closed: %v", err)
		}
		gotEp, _ := store.GetEndpoint(ctx, ep.ID)
		if gotEp.ConsecutiveFailures != 0 || gotEp.CircuitState != core.CircuitClosed {
			t.Fatalf("expected reset closed failures=0, got %+v", gotEp)
		}

		// Open circuit, verify ResetEndpointFailures does not close it, then verify fenced ReleaseHalfOpenProbe.
		if _, err := store.RecordEndpointFailure(ctx, ep.ID, core.FailurePolicy{FailureThreshold: 1, Cooldown: 10 * time.Second}, now); err != nil {
			t.Fatalf("RecordEndpointFailure open: %v", err)
		}
		if err := resetter.ResetEndpointFailures(ctx, ep.ID, now.Add(time.Second)); err != nil {
			t.Fatalf("ResetEndpointFailures open: %v", err)
		}
		gotEp, _ = store.GetEndpoint(ctx, ep.ID)
		if gotEp.CircuitState != core.CircuitOpen || gotEp.ConsecutiveFailures != 1 {
			t.Fatalf("ResetEndpointFailures must not touch open circuit: %+v", gotEp)
		}

		probeAt := now.Add(20 * time.Second)
		probeLease := 30 * time.Second
		if won, err := store.TryAcquireHalfOpenProbe(ctx, ep.ID, probeAt, probeLease); err != nil || !won {
			t.Fatalf("TryAcquireHalfOpenProbe = (%v, %v), want (true, nil)", won, err)
		}
		releaser, ok := store.(core.HalfOpenProbeReleaser)
		if !ok {
			t.Fatal("store must implement core.HalfOpenProbeReleaser")
		}
		// Wrong probeLeaseUntil must NOT clobber the active half-open probe.
		if err := releaser.ReleaseHalfOpenProbe(ctx, ep.ID, probeAt.Add(15*time.Second), probeAt.Add(time.Second)); err != nil {
			t.Fatalf("ReleaseHalfOpenProbe stale: %v", err)
		}
		gotEp, _ = store.GetEndpoint(ctx, ep.ID)
		if gotEp.CircuitState != core.CircuitHalfOpen {
			t.Fatalf("stale ReleaseHalfOpenProbe clobbered active probe: %+v", gotEp)
		}
		// Matching probeLeaseUntil releases the probe back to open for immediate re-acquire.
		if err := releaser.ReleaseHalfOpenProbe(ctx, ep.ID, probeAt.Add(probeLease), probeAt.Add(time.Second)); err != nil {
			t.Fatalf("ReleaseHalfOpenProbe owner: %v", err)
		}
		if won, err := store.TryAcquireHalfOpenProbe(ctx, ep.ID, probeAt.Add(time.Second), probeLease); err != nil || !won {
			t.Fatalf("re-acquire after ReleaseHalfOpenProbe = (%v, %v), want (true, nil)", won, err)
		}
	})
}
