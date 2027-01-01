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

	// %q-escaped characters (\ and ") inside *url.Error must still be redacted.
	escapedRaw := `https://example.com/hook?k=a\b&q="x"&token=SECRET456`
	if valErr := ValidateTargetURL(escapedRaw); valErr != nil {
		t.Fatalf("expected valid target URL, got %v", valErr)
	}
	escapedErr := &url.Error{Op: "Post", URL: escapedRaw, Err: errors.New("dial tcp: refused")}
	escapedMsg := redactURLInError(escapedErr, escapedRaw)
	if strings.Contains(escapedMsg, "SECRET456") {
		t.Fatalf("redacted %%q-escaped error leaks query secret: %s", escapedMsg)
	}

	// Unparseable URL containing userinfo must strip credentials too.
	malformed := "https://admin:TOPSECRET@example.com/%zz?tok=QSECRET"
	malformedErr := ValidateTargetURL(malformed)
	if malformedErr == nil {
		t.Fatal("expected malformed URL error")
	}
	malformedMsg := redactURLInError(malformedErr, malformed)
	for _, leak := range []string{"admin", "TOPSECRET", "QSECRET"} {
		if strings.Contains(malformedMsg, leak) {
			t.Fatalf("redacted malformed URL error leaks %q: %s", leak, malformedMsg)
		}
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

func TestHalfOpenProbeReleasedWhenLeaseExpiresAfterAcquisition(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))
	store := core.NewMemoryStore()
	past := clk.Now().Add(-time.Second)
	_ = store.CreateEndpoint(ctx, core.Endpoint{ID: "ep", URL: "https://example.com/h", Secret: "whsec_dGVzdA==", Status: core.EndpointActive,
		CircuitState: core.CircuitOpen, CircuitOpenUntil: &past, ConsecutiveFailures: 5, CreatedAt: clk.Now(), UpdatedAt: clk.Now()})
	ids, _ := Enqueue(ctx, store, EnqueueRequest{EndpointID: "ep", EventType: "e", Payload: []byte(`{}`)}, WithClock(clk))
	// Claim with a short 20s delivery lease, while dispatcher probe lease is 60s.
	batch, _ := store.ClaimBatch(ctx, "me", 1, 20*time.Second, clk.Now())

	// Advance clock by 25s INSIDE TryAcquireHalfOpenProbe: delivery lease is now expired,
	// while the freshly acquired 60s probe lease is still active and must be released.
	hooked := &advanceOnProbeStore{MemoryStore: store, clk: clk, advance: 25 * time.Second}
	d, _ := NewDispatcher(hooked, WithClock(clk), WithWorkerID("me"), WithConcurrency(1), WithLeaseDuration(time.Minute), WithHTTPClient(okTransport()))
	d.processDelivery(ctx, batch[0])

	if !hooked.acquired {
		t.Fatal("expected TryAcquireHalfOpenProbe to be called and succeed")
	}
	if !hooked.released {
		t.Fatal("expected ReleaseHalfOpenProbe to be called after post-acquisition lease expiry")
	}
	ep, _ := store.GetEndpoint(ctx, "ep")
	if ep.CircuitState != core.CircuitOpen {
		t.Fatalf("half-open probe not released back to open: %+v", ep)
	}
	if del, _ := store.GetDelivery(ctx, ids[0]); del.Status != core.DeliveryPending || del.Attempts != 0 {
		t.Fatalf("delivery should be pending with refunded attempt: %+v", del)
	}
}

func TestStaleHalfOpenProbeCannotClobberActiveProbe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	clk := newFakeClock(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))
	store := core.NewMemoryStore()
	past := clk.Now().Add(-time.Second)
	_ = store.CreateEndpoint(context.Background(), core.Endpoint{ID: "ep", URL: "https://example.com/h", Secret: "whsec_dGVzdA==", Status: core.EndpointActive,
		CircuitState: core.CircuitOpen, CircuitOpenUntil: &past, ConsecutiveFailures: 5, CreatedAt: clk.Now(), UpdatedAt: clk.Now()})
	_, _ = Enqueue(context.Background(), store, EnqueueRequest{EndpointID: "ep", EventType: "e", Payload: []byte(`{}`)}, WithClock(clk))

	// Worker A acquires the probe, stalls past its 30s probe lease; Worker B takes over the probe
	// with a new 30s lease; Worker A then shuts down/fails and must NOT clobber Worker B's probe.
	var workerBLeaseUntil time.Time
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		clk.Advance(35 * time.Second)
		ok, err := store.TryAcquireHalfOpenProbe(context.Background(), "ep", clk.Now(), 30*time.Second)
		if err != nil || !ok {
			t.Errorf("worker B TryAcquireHalfOpenProbe = (%v, %v), want (true, nil)", ok, err)
		}
		workerBLeaseUntil = clk.Now().Add(30 * time.Second)
		cancel()
		return nil, context.Canceled
	})}
	d, _ := NewDispatcher(store, WithClock(clk), WithWorkerID("worker-a"), WithConcurrency(1), WithLeaseDuration(30*time.Second), WithHTTPClient(client))
	if _, err := d.PollOnce(ctx); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	ep, _ := store.GetEndpoint(context.Background(), "ep")
	if ep.CircuitState != core.CircuitHalfOpen || ep.CircuitOpenUntil == nil || !ep.CircuitOpenUntil.Equal(workerBLeaseUntil) {
		t.Fatalf("worker A clobbered worker B's active probe: got %+v, want half_open until %v", ep, workerBLeaseUntil)
	}
}

type advanceOnProbeStore struct {
	*core.MemoryStore
	clk      *fakeClock
	advance  time.Duration
	acquired bool
	released bool
}

func (s *advanceOnProbeStore) TryAcquireHalfOpenProbe(ctx context.Context, id string, now time.Time, lease time.Duration) (bool, error) {
	ok, err := s.MemoryStore.TryAcquireHalfOpenProbe(ctx, id, now, lease)
	s.acquired = ok
	s.clk.Advance(s.advance)
	return ok, err
}

func (s *advanceOnProbeStore) ReleaseHalfOpenProbe(ctx context.Context, id string, probeLeaseUntil, now time.Time) error {
	s.released = true
	return s.MemoryStore.ReleaseHalfOpenProbe(ctx, id, probeLeaseUntil, now)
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
