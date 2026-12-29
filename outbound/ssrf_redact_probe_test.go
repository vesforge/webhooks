package outbound

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/vesforge/webhooks/core"
)

func TestRedactURLInErrorStripsQueryAndUserinfo(t *testing.T) {
	raw := "https://user:pw@example.com/hook?token=SECRET123#frag"
	err := &url.Error{Op: "Post", URL: raw, Err: errors.New("dial tcp: refused")}
	msg := redactURLInError(err, raw)
	for _, leak := range []string{"SECRET123", "pw", "frag"} {
		if strings.Contains(msg, leak) {
			t.Fatalf("redacted error leaks %q: %s", leak, msg)
		}
	}
	if !strings.Contains(msg, "example.com/hook") {
		t.Fatalf("expected host and path preserved: %s", msg)
	}
}

func TestStoredAttemptErrorDoesNotLeakQuery(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))
	store := core.NewMemoryStore()
	_ = store.CreateEndpoint(ctx, core.Endpoint{ID: "ep", URL: "https://example.com/h?token=SECRET123", Secret: "whsec_dGVzdA==", Status: core.EndpointActive,
		CircuitState: core.CircuitClosed, CreatedAt: clk.Now(), UpdatedAt: clk.Now()})
	ids, _ := Enqueue(ctx, store, EnqueueRequest{EndpointID: "ep", EventType: "e", Payload: []byte(`{}`)}, WithClock(clk))
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("connection reset")
	})}
	d, _ := NewDispatcher(store, WithClock(clk), WithConcurrency(1), WithHTTPClient(client))
	if _, err := d.PollOnce(ctx); err != nil {
		t.Fatal(err)
	}
	atts, _ := store.ListAttempts(ctx, ids[0])
	del, _ := store.GetDelivery(ctx, ids[0])
	if len(atts) != 1 || strings.Contains(atts[0].ErrorMessage, "SECRET123") || strings.Contains(del.LastError, "SECRET123") {
		t.Fatalf("stored error leaks URL query: attempts=%+v lastError=%q", atts, del.LastError)
	}
}

func TestSSRFBlocksNewRanges(t *testing.T) {
	for _, u := range []string{
		"https://[2001:1::1]/h",
		"https://[2001:3::1]/h",
		"https://[2620:4f:8000::1]/h",
		"https://metadata.goog/h",
	} {
		if err := ValidateTargetURL(u); err == nil {
			t.Errorf("expected %s to be blocked", u)
		}
	}
}

func TestHalfOpenProbeReleasedWhenShutdownBeforeAttempt(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))
	store := core.NewMemoryStore()
	past := clk.Now().Add(-time.Second)
	_ = store.CreateEndpoint(ctx, core.Endpoint{ID: "ep", URL: "https://example.com/h", Secret: "whsec_dGVzdA==", Status: core.EndpointActive,
		CircuitState: core.CircuitOpen, CircuitOpenUntil: &past, ConsecutiveFailures: 5, CreatedAt: clk.Now(), UpdatedAt: clk.Now()})
	ids, _ := Enqueue(ctx, store, EnqueueRequest{EndpointID: "ep", EventType: "e", Payload: []byte(`{}`)}, WithClock(clk))
	d, _ := NewDispatcher(store, WithClock(clk), WithWorkerID("me"), WithConcurrency(1), WithHTTPClient(okTransport()))
	batch, _ := store.ClaimBatch(ctx, "me", 1, time.Minute, clk.Now())

	// Expired lease after probe acquisition: the probe must not stay stranded.
	clk.Advance(2 * time.Minute)
	d.processDelivery(ctx, batch[0])
	ep, _ := store.GetEndpoint(ctx, "ep")
	if ep.CircuitState == core.CircuitHalfOpen {
		t.Fatalf("half-open probe stranded: %+v", ep)
	}
	if del, _ := store.GetDelivery(ctx, ids[0]); del.Status != core.DeliveryPending {
		t.Fatalf("delivery should be pending: %+v", del)
	}
}

func TestHalfOpenProbeReleasedOnCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	clk := newFakeClock(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))
	store := core.NewMemoryStore()
	past := clk.Now().Add(-time.Second)
	_ = store.CreateEndpoint(context.Background(), core.Endpoint{ID: "ep", URL: "https://example.com/h", Secret: "whsec_dGVzdA==", Status: core.EndpointActive,
		CircuitState: core.CircuitOpen, CircuitOpenUntil: &past, CreatedAt: clk.Now(), UpdatedAt: clk.Now()})
	_, _ = Enqueue(context.Background(), store, EnqueueRequest{EndpointID: "ep", EventType: "e", Payload: []byte(`{}`)}, WithClock(clk))
	// Cancel as soon as the probe is acquired, before the HTTP attempt begins.
	wrapped := &cancelOnProbeStore{MemoryStore: store, cancel: cancel}
	d, _ := NewDispatcher(wrapped, WithClock(clk), WithWorkerID("me"), WithConcurrency(1), WithHTTPClient(okTransport()))
	batch, _ := store.ClaimBatch(context.Background(), "me", 1, time.Minute, clk.Now())
	d.processDelivery(ctx, batch[0])
	ep, _ := store.GetEndpoint(context.Background(), "ep")
	if ep.CircuitState != core.CircuitOpen {
		t.Fatalf("expected probe released back to open, got %+v", ep)
	}
}

type cancelOnProbeStore struct {
	*core.MemoryStore
	cancel context.CancelFunc
}

func (s *cancelOnProbeStore) TryAcquireHalfOpenProbe(ctx context.Context, id string, now time.Time, lease time.Duration) (bool, error) {
	ok, err := s.MemoryStore.TryAcquireHalfOpenProbe(ctx, id, now, lease)
	s.cancel()
	return ok, err
}
