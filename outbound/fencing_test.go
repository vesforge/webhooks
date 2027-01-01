package outbound

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/vesforge/webhooks/core"
)

type staleEndpointStore struct {
	*core.MemoryStore
	snapshot core.Endpoint
}

func (s *staleEndpointStore) GetEndpoint(context.Context, string) (core.Endpoint, error) {
	return s.snapshot, nil
}

func okTransport() *http.Client {
	return &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
	})}
}

func TestNonProbeSuccessDoesNotCloseOpenCircuit(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))
	mem := core.NewMemoryStore()
	openUntil := clk.Now().Add(time.Minute)
	if err := mem.CreateEndpoint(ctx, core.Endpoint{
		ID: "ep", URL: "https://example.com/h", Secret: "whsec_dGVzdA==", Status: core.EndpointActive,
		CircuitState: core.CircuitOpen, CircuitOpenUntil: &openUntil, ConsecutiveFailures: 5,
		CreatedAt: clk.Now(), UpdatedAt: clk.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	// The dispatcher observed a closed circuit with failures, but the circuit opened meanwhile.
	store := &staleEndpointStore{MemoryStore: mem, snapshot: core.Endpoint{
		ID: "ep", URL: "https://example.com/h", Secret: "whsec_dGVzdA==", Status: core.EndpointActive,
		CircuitState: core.CircuitClosed, ConsecutiveFailures: 2,
	}}
	if _, err := Enqueue(ctx, store, EnqueueRequest{EndpointID: "ep", EventType: "e", Payload: []byte(`{}`)}, WithClock(clk)); err != nil {
		t.Fatal(err)
	}
	d, err := NewDispatcher(store, WithClock(clk), WithConcurrency(1), WithHTTPClient(okTransport()))
	if err != nil {
		t.Fatal(err)
	}
	if n, err := d.PollOnce(ctx); err != nil || n != 1 {
		t.Fatalf("PollOnce = (%d, %v)", n, err)
	}
	ep, _ := mem.GetEndpoint(ctx, "ep")
	if ep.CircuitState != core.CircuitOpen || ep.ConsecutiveFailures != 5 {
		t.Fatalf("non-probe success must not touch an open circuit, got %+v", ep)
	}
}

func TestResetEndpointFailuresOnlyWhenClosed(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	mem := core.NewMemoryStore()
	for _, st := range []core.CircuitState{core.CircuitClosed, core.CircuitHalfOpen} {
		id := "ep-" + string(st)
		_ = mem.CreateEndpoint(ctx, core.Endpoint{ID: id, URL: "https://example.com/h", Secret: "s", Status: core.EndpointActive,
			CircuitState: st, ConsecutiveFailures: 3, CreatedAt: now, UpdatedAt: now})
		if err := mem.ResetEndpointFailures(ctx, id, now); err != nil {
			t.Fatal(err)
		}
		ep, _ := mem.GetEndpoint(ctx, id)
		wantFailures := 3
		if st == core.CircuitClosed {
			wantFailures = 0
		}
		if ep.ConsecutiveFailures != wantFailures || ep.CircuitState != st {
			t.Fatalf("%s: got %+v", st, ep)
		}
	}
}

func TestLeaseLostSkipsEndpointFailureAndDeliveryWrite(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))
	store := core.NewMemoryStore()
	_ = store.CreateEndpoint(ctx, core.Endpoint{ID: "ep", URL: "https://example.com/h", Secret: "whsec_dGVzdA==", Status: core.EndpointActive,
		CircuitState: core.CircuitClosed, CreatedAt: clk.Now(), UpdatedAt: clk.Now()})
	ids, err := Enqueue(ctx, store, EnqueueRequest{EndpointID: "ep", EventType: "e", Payload: []byte(`{}`)}, WithClock(clk))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		// Lease lapses and another worker reclaims the delivery while the request is in flight.
		clk.Advance(time.Minute)
		if _, err := store.ClaimBatch(ctx, "other", 5, time.Hour, clk.Now()); err != nil {
			t.Error(err)
		}
		return &http.Response{StatusCode: http.StatusInternalServerError, Body: http.NoBody}, nil
	})}
	d, _ := NewDispatcher(store, WithClock(clk), WithWorkerID("me"), WithConcurrency(1), WithLeaseDuration(30*time.Second), WithHTTPClient(client))
	if _, err := d.PollOnce(ctx); err != nil {
		t.Fatal(err)
	}
	del, _ := store.GetDelivery(ctx, ids[0])
	if del.LockedBy != "other" || del.Status != core.DeliveryProcessing || del.Attempts != 2 {
		t.Fatalf("new lease owner state was overwritten: %+v", del)
	}
	if ep, _ := store.GetEndpoint(ctx, "ep"); ep.ConsecutiveFailures != 0 {
		t.Fatalf("endpoint failure recorded despite lost lease: %+v", ep)
	}
}

func TestExpiredLeaseBeforeAttemptReschedulesWithoutBurningAttempt(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))
	store := core.NewMemoryStore()
	_ = store.CreateEndpoint(ctx, core.Endpoint{ID: "ep", URL: "https://example.com/h", Secret: "whsec_dGVzdA==", Status: core.EndpointActive,
		CircuitState: core.CircuitClosed, CreatedAt: clk.Now(), UpdatedAt: clk.Now()})
	ids, _ := Enqueue(ctx, store, EnqueueRequest{EndpointID: "ep", EventType: "e", Payload: []byte(`{}`)}, WithClock(clk))
	d, _ := NewDispatcher(store, WithClock(clk), WithWorkerID("me"), WithConcurrency(1), WithLeaseDuration(time.Second), WithHTTPClient(okTransport()))
	batch, err := store.ClaimBatch(ctx, "me", 1, time.Second, clk.Now())
	if err != nil || len(batch) != 1 {
		t.Fatalf("claim: %v %v", batch, err)
	}
	clk.Advance(5 * time.Second) // lease sat queued past its expiry
	d.processDelivery(ctx, batch[0])
	del, _ := store.GetDelivery(ctx, ids[0])
	if del.Status != core.DeliveryPending || del.Attempts != 0 {
		t.Fatalf("expected pending with attempt refunded, got %+v", del)
	}
}

func TestNewDispatcherNormalizesLeaseShorterThanRequestTimeout(t *testing.T) {
	d, err := NewDispatcher(core.NewMemoryStore(), WithLeaseDuration(5*time.Second),
		WithHTTPClient(&http.Client{Timeout: 20 * time.Second, Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, nil })}))
	if err != nil {
		t.Fatal(err)
	}
	if d.leaseDuration < 20*time.Second+postHTTPWriteTimeout {
		t.Fatalf("lease %v must be at least timeout + postHTTPWriteTimeout", d.leaseDuration)
	}

	// Margin gap: lease > timeout but < timeout + postHTTPWriteTimeout must still be raised.
	dMargin, err := NewDispatcher(core.NewMemoryStore(), WithRequestTimeout(28*time.Second), WithLeaseDuration(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if dMargin.leaseDuration != 28*time.Second+postHTTPWriteTimeout {
		t.Fatalf("lease %v, want %v", dMargin.leaseDuration, 28*time.Second+postHTTPWriteTimeout)
	}

	// Custom client with zero Timeout inherits WithRequestTimeout without mutating caller client.
	orig := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, nil })}
	dCustom, err := NewDispatcher(core.NewMemoryStore(), WithHTTPClient(orig), WithRequestTimeout(7*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if orig.Timeout != 0 {
		t.Fatalf("caller client mutated: timeout=%v", orig.Timeout)
	}
	if dCustom.httpClient.Timeout != 7*time.Second {
		t.Fatalf("custom client timeout = %v, want 7s", dCustom.httpClient.Timeout)
	}
}

type waveSpyStore struct {
	*core.MemoryStore
	limits []int
}

func (s *waveSpyStore) ClaimBatch(ctx context.Context, workerID string, limit int, leaseDuration time.Duration, now time.Time) ([]core.Delivery, error) {
	s.limits = append(s.limits, limit)
	return s.MemoryStore.ClaimBatch(ctx, workerID, limit, leaseDuration, now)
}

func TestPollOnceClaimsInConcurrencySizedWaves(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))
	store := &waveSpyStore{MemoryStore: core.NewMemoryStore()}
	_ = store.CreateEndpoint(ctx, core.Endpoint{ID: "ep", URL: "https://example.com/h", Secret: "whsec_dGVzdA==", Status: core.EndpointActive,
		CircuitState: core.CircuitClosed, CreatedAt: clk.Now(), UpdatedAt: clk.Now()})
	for i := 0; i < 7; i++ {
		_, _ = Enqueue(ctx, store, EnqueueRequest{EndpointID: "ep", EventType: fmt.Sprintf("e%d", i), Payload: []byte(`{}`)}, WithClock(clk))
	}
	d, _ := NewDispatcher(store, WithClock(clk), WithConcurrency(2), WithBatchSize(6), WithHTTPClient(okTransport()))
	n, err := d.PollOnce(ctx)
	if err != nil || n != 6 {
		t.Fatalf("PollOnce = (%d, %v), want 6", n, err)
	}
	if len(store.limits) != 3 || store.limits[0] != 2 || store.limits[1] != 2 || store.limits[2] != 2 {
		t.Fatalf("expected 3 waves of limit=2, got %v", store.limits)
	}
}

func TestPollOnceCancelledContextDoesNotLoop(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))
	store := &waveSpyStore{MemoryStore: core.NewMemoryStore()}
	_ = store.CreateEndpoint(context.Background(), core.Endpoint{ID: "ep", URL: "https://example.com/h", Secret: "whsec_dGVzdA==", Status: core.EndpointActive,
		CircuitState: core.CircuitClosed, CreatedAt: clk.Now(), UpdatedAt: clk.Now()})
	for i := 0; i < 4; i++ {
		_, _ = Enqueue(context.Background(), store, EnqueueRequest{EndpointID: "ep", EventType: fmt.Sprintf("e%d", i), Payload: []byte(`{}`)}, WithClock(clk))
	}
	d, _ := NewDispatcher(store, WithClock(clk), WithConcurrency(2), WithBatchSize(4), WithHTTPClient(okTransport()))

	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	n, err := d.PollOnce(cancelledCtx)
	if n != 0 || err != context.Canceled {
		t.Fatalf("PollOnce(cancelled) = (%d, %v), want (0, context.Canceled)", n, err)
	}
	if len(store.limits) != 0 {
		t.Fatalf("expected 0 ClaimBatch calls on pre-cancelled ctx, got %v", store.limits)
	}

	// Cancel right inside ClaimBatch so processBatch defers all wave rows (dispatched==0): must not loop.
	ctx2, cancel2 := context.WithCancel(context.Background())
	cancelOnClaim := &cancelOnClaimStore{MemoryStore: store.MemoryStore, cancel: cancel2}
	d2, _ := NewDispatcher(cancelOnClaim, WithClock(clk), WithConcurrency(2), WithBatchSize(4), WithHTTPClient(okTransport()))
	n2, err2 := d2.PollOnce(ctx2)
	if err2 != nil || n2 != 0 {
		t.Fatalf("PollOnce(cancel-on-claim) = (%d, %v), want (0, nil)", n2, err2)
	}
	if cancelOnClaim.calls != 1 {
		t.Fatalf("expected exactly 1 ClaimBatch call, got %d", cancelOnClaim.calls)
	}
}

type cancelOnClaimStore struct {
	*core.MemoryStore
	cancel context.CancelFunc
	calls  int
}

func (s *cancelOnClaimStore) ClaimBatch(ctx context.Context, workerID string, limit int, leaseDuration time.Duration, now time.Time) ([]core.Delivery, error) {
	s.calls++
	batch, err := s.MemoryStore.ClaimBatch(ctx, workerID, limit, leaseDuration, now)
	s.cancel()
	return batch, err
}

func TestWithHTTPClientCopiesAndBlocksRedirects(t *testing.T) {
	orig := &http.Client{}
	d, err := NewDispatcher(core.NewMemoryStore(), WithHTTPClient(orig))
	if err != nil {
		t.Fatal(err)
	}
	if orig.CheckRedirect != nil {
		t.Fatal("caller's client must not be mutated")
	}
	if d.httpClient == orig || d.httpClient.CheckRedirect == nil {
		t.Fatal("expected copied client with CheckRedirect forced")
	}
	if got := d.httpClient.CheckRedirect(nil, nil); got != http.ErrUseLastResponse {
		t.Fatalf("CheckRedirect = %v", got)
	}
}
