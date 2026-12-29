package outbound

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/vesforge/webhooks/core"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(t time.Time) *fakeClock {
	return &fakeClock{now: t.UTC()}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type fakeTx struct{ core.DBTX }

type txInspectingStore struct {
	*core.MemoryStore
	sawTx bool
}

func (s *txInspectingStore) InsertDeliveries(ctx context.Context, deliveries []core.Delivery) error {
	if _, ok := core.TxFromContext(ctx); ok {
		s.sawTx = true
	}
	return s.MemoryStore.InsertDeliveries(ctx, deliveries)
}

func TestEnqueue(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC))

	if _, err := Enqueue(ctx, nil, EnqueueRequest{EventType: "order.created"}); !errors.Is(err, core.ErrNilStore) {
		t.Fatalf("nil store err = %v, want ErrNilStore", err)
	}

	store := &txInspectingStore{MemoryStore: core.NewMemoryStore()}
	if _, err := Enqueue(ctx, store, EnqueueRequest{}); !errors.Is(err, core.ErrEmptyEventType) {
		t.Fatalf("empty event err = %v, want ErrEmptyEventType", err)
	}
	if _, err := Enqueue(ctx, store, EnqueueRequest{EventType: "order.created"}); !errors.Is(err, core.ErrNoMatchingEndpoints) {
		t.Fatalf("no matching endpoints err = %v, want ErrNoMatchingEndpoints", err)
	}

	_ = store.CreateEndpoint(ctx, core.Endpoint{
		ID:         "ep_match",
		URL:        "https://a.example.com/hook",
		Secret:     "whsec_YQ==",
		EventTypes: []string{"order.created"},
		Status:     core.EndpointActive,
	})
	_ = store.CreateEndpoint(ctx, core.Endpoint{
		ID:     "ep_wildcard",
		URL:    "https://b.example.com/hook",
		Secret: "whsec_Yg==",
		Status: core.EndpointActive,
	})
	_ = store.CreateEndpoint(ctx, core.Endpoint{
		ID:         "ep_other",
		URL:        "https://c.example.com/hook",
		Secret:     "whsec_Yw==",
		EventTypes: []string{"invoice.paid"},
		Status:     core.EndpointActive,
	})
	_ = store.CreateEndpoint(ctx, core.Endpoint{
		ID:     "ep_disabled",
		URL:    "https://d.example.com/hook",
		Secret: "whsec_ZA==",
		Status: core.EndpointDisabled,
	})

	if _, err := Enqueue(ctx, store, EnqueueRequest{EventType: "order.created", EndpointID: "ep_disabled"}); !errors.Is(err, core.ErrEndpointDisabled) {
		t.Fatalf("disabled endpoint err = %v, want ErrEndpointDisabled", err)
	}

	// Ensure non-nil DBTX interface value is attached.
	var nonNilTx core.DBTX = &fakeTx{}
	txCtx := core.WithTx(ctx, nonNilTx)

	ids, err := Enqueue(txCtx, store, EnqueueRequest{
		EventType: "order.created",
		Payload:   []byte(`{"id":1}`),
		Headers:   map[string]string{"X-Trace": "abc"},
	}, WithClock(clk), WithDefaultMaxAttempts(7))
	if err != nil {
		t.Fatalf("Enqueue fanout err = %v", err)
	}
	if !store.sawTx {
		t.Fatalf("expected InsertDeliveries to receive caller tx in context")
	}
	if len(ids) != 2 {
		t.Fatalf("fanout ids = %d, want 2", len(ids))
	}
	for _, id := range ids {
		d, err := store.GetDelivery(ctx, id)
		if err != nil {
			t.Fatalf("missing delivery %s: %v", id, err)
		}
		if d.MaxAttempts != 7 {
			t.Fatalf("MaxAttempts = %d, want 7", d.MaxAttempts)
		}
		if d.Headers["X-Trace"] != "abc" {
			t.Fatalf("headers = %v, want X-Trace=abc", d.Headers)
		}
	}

	singleIDs, err := Enqueue(ctx, store, EnqueueRequest{
		EventType:   "custom.event",
		EndpointID:  "ep_match",
		Payload:     []byte(`{}`),
		MaxAttempts: 2,
	}, WithClock(clk))
	if err != nil || len(singleIDs) != 1 {
		t.Fatalf("single endpoint enqueue ids=%v err=%v", singleIDs, err)
	}
}

func TestDispatcher_SuccessSignatureAndHeaderOverwrite(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 27, 11, 0, 0, 0, time.UTC))
	store := core.NewMemoryStore()

	curKey := []byte("current-secret-bytes-1234")
	prevKey := []byte("previous-secret-bytes-567")
	future := clk.Now().Add(1 * time.Hour)

	var (
		gotHeaders http.Header
		gotBody    []byte
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeaders = r.Header.Clone()
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte("accepted"))
	}))
	defer srv.Close()

	_ = store.CreateEndpoint(ctx, core.Endpoint{
		ID:                      "ep_1",
		URL:                     srv.URL + "/webhook",
		Secret:                  "whsec_" + base64.StdEncoding.EncodeToString(curKey),
		PreviousSecret:          "whsec_" + base64.StdEncoding.EncodeToString(prevKey),
		PreviousSecretExpiresAt: &future,
		Status:                  core.EndpointActive,
	})

	ids, err := Enqueue(ctx, store, EnqueueRequest{
		EventType:  "order.paid",
		EndpointID: "ep_1",
		Payload:    []byte(`{"order_id":"ord_9"}`),
		Headers: map[string]string{
			"X-Custom":          "val",
			"Content-Type":      "application/cloudevents+json",
			"Webhook-Signature": "v1,forged",
			"webhook-id":        "forged-id",
			"webhook-timestamp": "0",
		},
	}, WithClock(clk))
	if err != nil {
		t.Fatalf("Enqueue err = %v", err)
	}

	d, err := NewDispatcher(
		store,
		WithClock(clk),
		WithWorkerID("worker-1"),
		WithAllowHTTP(true),
		WithAllowLoopbackForTesting(true),
	)
	if err != nil {
		t.Fatalf("NewDispatcher err = %v", err)
	}

	n, err := d.PollOnce(ctx)
	if err != nil {
		t.Fatalf("PollOnce err = %v", err)
	}
	if n != 1 {
		t.Fatalf("PollOnce processed = %d, want 1", n)
	}

	deliv, err := store.GetDelivery(ctx, ids[0])
	if err != nil || deliv.Status != core.DeliveryDelivered {
		t.Fatalf("delivery = %+v (err=%v), want delivered", deliv, err)
	}
	if gotHeaders.Get("X-Custom") != "val" {
		t.Fatalf("X-Custom = %q, want val", gotHeaders.Get("X-Custom"))
	}
	if gotHeaders.Get("Content-Type") != "application/cloudevents+json" {
		t.Fatalf("Content-Type = %q, want custom content-type", gotHeaders.Get("Content-Type"))
	}
	if gotHeaders.Get("webhook-id") != ids[0] {
		t.Fatalf("webhook-id = %q, want %q (must overwrite spoofed header)", gotHeaders.Get("webhook-id"), ids[0])
	}
	if gotHeaders.Get("webhook-timestamp") == "0" {
		t.Fatalf("webhook-timestamp was not overwritten")
	}

	sigs := strings.Fields(gotHeaders.Get("webhook-signature"))
	if len(sigs) != 2 {
		t.Fatalf("expected 2 dual-rotation signatures, got %q", gotHeaders.Get("webhook-signature"))
	}
	for i, key := range [][]byte{curKey, prevKey} {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(gotHeaders.Get("webhook-id") + "." + gotHeaders.Get("webhook-timestamp") + "."))
		mac.Write(gotBody)
		want := "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
		if sigs[i] != want {
			t.Fatalf("sig[%d] = %q, want %q", i, sigs[i], want)
		}
	}

	attempts, err := store.ListAttempts(ctx, ids[0])
	if err != nil || len(attempts) != 1 {
		t.Fatalf("attempts = %+v, err = %v", attempts, err)
	}
	if attempts[0].StatusCode != http.StatusAccepted || attempts[0].ResponseBody != "accepted" {
		t.Fatalf("attempt = %+v", attempts[0])
	}
}

func TestDispatcher_URLValidationWithCustomClient_And_SSRFBlock(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 27, 11, 0, 0, 0, time.UTC))
	store := core.NewMemoryStore()

	var serverHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		serverHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// http:// endpoint when WithAllowHTTP is false, even with custom httpClient.
	_ = store.CreateEndpoint(ctx, core.Endpoint{
		ID:     "ep_http",
		URL:    srv.URL,
		Secret: "whsec_YQ==",
		Status: core.EndpointActive,
	})
	ids, _ := Enqueue(ctx, store, EnqueueRequest{
		EventType:   "evt",
		EndpointID:  "ep_http",
		Payload:     []byte(`{}`),
		MaxAttempts: 1,
	}, WithClock(clk))

	customCalled := false
	customClient := &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			customCalled = true
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok"))}, nil
		}),
	}
	dCustom, _ := NewDispatcher(store, WithClock(clk), WithHTTPClient(customClient))
	_, _ = dCustom.PollOnce(ctx)
	if customCalled {
		t.Fatalf("custom HTTP client must not be called when ValidateTargetURL rejects http://")
	}
	deliv, _ := store.GetDelivery(ctx, ids[0])
	if deliv.Status != core.DeliveryDead || !strings.Contains(deliv.LastError, "https") {
		t.Fatalf("delivery = %+v, want dead due to https requirement", deliv)
	}

	// Default safe client with AllowHTTP=true but AllowLoopback=false blocks 127.0.0.1.
	ids2, _ := Enqueue(ctx, store, EnqueueRequest{
		EventType:   "evt",
		EndpointID:  "ep_http",
		Payload:     []byte(`{}`),
		MaxAttempts: 1,
	}, WithClock(clk))
	dSSRF, _ := NewDispatcher(store, WithClock(clk), WithAllowHTTP(true))
	_, _ = dSSRF.PollOnce(ctx)
	if serverHits.Load() != 0 {
		t.Fatalf("server hit %d times, want 0", serverHits.Load())
	}
	deliv2, _ := store.GetDelivery(ctx, ids2[0])
	if deliv2.Status != core.DeliveryDead || !strings.Contains(deliv2.LastError, ErrSSRFBlocked.Error()) {
		t.Fatalf("delivery2 = %+v, want dead with ErrSSRFBlocked", deliv2)
	}
}

func TestDispatcher_RedirectsResponseCapAndSanitization(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 27, 11, 0, 0, 0, time.UTC))
	store := core.NewMemoryStore()

	var redirTargetHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redir":
			http.Redirect(w, r, "/final", http.StatusMovedPermanently)
		case "/final":
			redirTargetHits.Add(1)
			w.WriteHeader(http.StatusOK)
		case "/huge":
			w.WriteHeader(http.StatusOK)
			invalid := append([]byte("hello\xff\xfe\x00"), make([]byte, 512)...)
			_, _ = w.Write(invalid)
		}
	}))
	defer srv.Close()

	_ = store.CreateEndpoint(ctx, core.Endpoint{ID: "ep_redir", URL: srv.URL + "/redir", Secret: "whsec_YQ==", Status: core.EndpointActive})
	_ = store.CreateEndpoint(ctx, core.Endpoint{ID: "ep_huge", URL: srv.URL + "/huge", Secret: "whsec_YQ==", Status: core.EndpointActive})

	redirIDs, _ := Enqueue(ctx, store, EnqueueRequest{EventType: "e", EndpointID: "ep_redir", Payload: []byte(`{}`), MaxAttempts: 1}, WithClock(clk))
	hugeIDs, _ := Enqueue(ctx, store, EnqueueRequest{EventType: "e", EndpointID: "ep_huge", Payload: []byte(`{}`), MaxAttempts: 1}, WithClock(clk))

	d, _ := NewDispatcher(
		store,
		WithClock(clk),
		WithAllowHTTP(true),
		WithAllowLoopbackForTesting(true),
		WithMaxResponseBytes(64),
	)
	_, _ = d.PollOnce(ctx)

	if redirTargetHits.Load() != 0 {
		t.Fatalf("redirect target was followed")
	}
	redirDeliv, _ := store.GetDelivery(ctx, redirIDs[0])
	if redirDeliv.Status != core.DeliveryDead {
		t.Fatalf("redirect delivery status = %s, want dead", redirDeliv.Status)
	}
	redirAttempts, _ := store.ListAttempts(ctx, redirIDs[0])
	if len(redirAttempts) != 1 || redirAttempts[0].StatusCode != http.StatusMovedPermanently {
		t.Fatalf("redirect attempts = %+v", redirAttempts)
	}

	hugeDeliv, _ := store.GetDelivery(ctx, hugeIDs[0])
	if hugeDeliv.Status != core.DeliveryDelivered {
		t.Fatalf("huge delivery status = %s, want delivered", hugeDeliv.Status)
	}
	hugeAttempts, _ := store.ListAttempts(ctx, hugeIDs[0])
	if len(hugeAttempts) != 1 {
		t.Fatalf("huge attempts = %+v", hugeAttempts)
	}
	body := hugeAttempts[0].ResponseBody
	if len(body) > 64 {
		t.Fatalf("ResponseBody len = %d, want <= 64", len(body))
	}
	if !utf8.ValidString(body) || strings.ContainsRune(body, 0) {
		t.Fatalf("ResponseBody is not sanitized valid UTF-8: %q", body)
	}
}

func TestDispatcher_BackoffJitterAndDLQ(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	clk := newFakeClock(start)
	store := core.NewMemoryStore()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("boom"))
	}))
	defer srv.Close()

	_ = store.CreateEndpoint(ctx, core.Endpoint{ID: "ep_fail", URL: srv.URL, Secret: "whsec_YQ==", Status: core.EndpointActive})
	ids, _ := Enqueue(ctx, store, EnqueueRequest{EventType: "e", EndpointID: "ep_fail", Payload: []byte(`{}`), MaxAttempts: 3}, WithClock(clk))

	d, _ := NewDispatcher(
		store,
		WithClock(clk),
		WithAllowHTTP(true),
		WithAllowLoopbackForTesting(true),
		WithBackoff(2*time.Second, 10*time.Second),
		WithJitterFraction(0.2),
		WithCircuitBreaker(0, 0),
	)

	// Attempt 1
	_, _ = d.PollOnce(ctx)
	d1, _ := store.GetDelivery(ctx, ids[0])
	if d1.Status != core.DeliveryPending || d1.Attempts != 1 {
		t.Fatalf("after attempt 1: %+v", d1)
	}
	delay1 := d1.AvailableAt.Sub(start)
	if delay1 < 1600*time.Millisecond || delay1 > 2400*time.Millisecond {
		t.Fatalf("attempt 1 backoff = %v, want in [1.6s, 2.4s]", delay1)
	}

	// Attempt 2
	clk.Advance(delay1)
	t2 := clk.Now()
	_, _ = d.PollOnce(ctx)
	d2, _ := store.GetDelivery(ctx, ids[0])
	if d2.Status != core.DeliveryPending || d2.Attempts != 2 {
		t.Fatalf("after attempt 2: %+v", d2)
	}
	delay2 := d2.AvailableAt.Sub(t2)
	if delay2 < 3200*time.Millisecond || delay2 > 4800*time.Millisecond {
		t.Fatalf("attempt 2 backoff = %v, want in [3.2s, 4.8s]", delay2)
	}

	// Attempt 3 -> DLQ
	clk.Advance(delay2)
	_, _ = d.PollOnce(ctx)
	d3, _ := store.GetDelivery(ctx, ids[0])
	if d3.Status != core.DeliveryDead || d3.Attempts != 3 {
		t.Fatalf("after attempt 3: %+v, want dead with 3 attempts", d3)
	}
	attempts, _ := store.ListAttempts(ctx, ids[0])
	if len(attempts) != 3 {
		t.Fatalf("attempts count = %d, want 3", len(attempts))
	}
}

func TestDispatcher_CircuitBreakerCooldownHalfOpenAndRecovery(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 12, 27, 13, 0, 0, 0, time.UTC)
	clk := newFakeClock(start)
	store := core.NewMemoryStore()

	var failRequests atomic.Bool
	failRequests.Store(true)
	var hits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		if failRequests.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	_ = store.CreateEndpoint(ctx, core.Endpoint{ID: "ep_cb", URL: srv.URL, Secret: "whsec_YQ==", Status: core.EndpointActive})
	ids, _ := Enqueue(ctx, store, EnqueueRequest{EventType: "e", EndpointID: "ep_cb", Payload: []byte(`1`), MaxAttempts: 10}, WithClock(clk))
	ids2, _ := Enqueue(ctx, store, EnqueueRequest{EventType: "e", EndpointID: "ep_cb", Payload: []byte(`2`), MaxAttempts: 10}, WithClock(clk))

	d, _ := NewDispatcher(
		store,
		WithClock(clk),
		WithAllowHTTP(true),
		WithAllowLoopbackForTesting(true),
		WithBatchSize(1),
		WithBackoff(1*time.Second, 5*time.Second),
		WithJitterFraction(0),
		WithCircuitBreaker(2, 30*time.Second),
	)

	// 1st delivery fails -> consecutive failures = 1, circuit closed.
	_, _ = d.PollOnce(ctx)
	ep, _ := store.GetEndpoint(ctx, "ep_cb")
	if ep.CircuitState != core.CircuitClosed || ep.ConsecutiveFailures != 1 {
		t.Fatalf("after 1st failure: %+v", ep)
	}

	// 2nd delivery fails -> consecutive failures = 2, circuit opens for 30s.
	_, _ = d.PollOnce(ctx)
	ep, _ = store.GetEndpoint(ctx, "ep_cb")
	if ep.CircuitState != core.CircuitOpen || ep.ConsecutiveFailures != 2 {
		t.Fatalf("after 2nd failure: %+v", ep)
	}

	// 3rd delivery enqueued & claimed while circuit open -> deferred without HTTP call and without burning Attempts.
	ids3, _ := Enqueue(ctx, store, EnqueueRequest{EventType: "e", EndpointID: "ep_cb", Payload: []byte(`3`), MaxAttempts: 10}, WithClock(clk))
	allIDs := []string{ids[0], ids2[0], ids3[0]}
	hitsBefore := hits.Load()
	_, _ = d.PollOnce(ctx)
	if hits.Load() != hitsBefore {
		t.Fatalf("expected 0 HTTP hits while circuit open, got %d", hits.Load()-hitsBefore)
	}
	d3, _ := store.GetDelivery(ctx, allIDs[2])
	if d3.Status != core.DeliveryPending || d3.Attempts != 0 {
		t.Fatalf("deferred delivery = %+v, want pending with 0 attempts", d3)
	}
	if !d3.AvailableAt.Equal(start.Add(30 * time.Second)) {
		t.Fatalf("deferred AvailableAt = %v, want %v", d3.AvailableAt, start.Add(30*time.Second))
	}

	// Advance past cooldown -> probe fails, re-opens circuit.
	clk.Advance(31 * time.Second)
	_, _ = d.PollOnce(ctx)
	ep, _ = store.GetEndpoint(ctx, "ep_cb")
	if ep.CircuitState != core.CircuitOpen || ep.ConsecutiveFailures != 3 {
		t.Fatalf("after failed half-open probe: %+v", ep)
	}

	// Advance past cooldown again, server recovers -> half-open probe succeeds and closes circuit.
	failRequests.Store(false)
	clk.Advance(31 * time.Second)
	for i := 0; i < 5; i++ {
		_, _ = d.PollOnce(ctx)
	}

	ep, _ = store.GetEndpoint(ctx, "ep_cb")
	if ep.CircuitState != core.CircuitClosed || ep.ConsecutiveFailures != 0 {
		t.Fatalf("after recovery: %+v, want closed with 0 failures", ep)
	}
	for _, id := range allIDs {
		deliv, _ := store.GetDelivery(ctx, id)
		if deliv.Status != core.DeliveryDelivered {
			t.Fatalf("delivery %s = %+v, want delivered", id, deliv)
		}
	}
}

func TestDispatcher_HalfOpenSingleProbeContention(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 12, 27, 13, 30, 0, 0, time.UTC)
	clk := newFakeClock(start)
	store := core.NewMemoryStore()

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	expired := start.Add(-1 * time.Second)
	_ = store.CreateEndpoint(ctx, core.Endpoint{
		ID:                  "ep_ho",
		URL:                 srv.URL,
		Secret:              "whsec_YQ==",
		Status:              core.EndpointActive,
		CircuitState:        core.CircuitOpen,
		CircuitOpenUntil:    &expired,
		ConsecutiveFailures: 3,
	})
	acquired, err := store.TryAcquireHalfOpenProbe(ctx, "ep_ho", start, 30*time.Second)
	if err != nil || !acquired {
		t.Fatalf("TryAcquireHalfOpenProbe = %v, %v", acquired, err)
	}

	ids, _ := Enqueue(ctx, store, EnqueueRequest{EventType: "e", EndpointID: "ep_ho", Payload: []byte(`1`), MaxAttempts: 5}, WithClock(clk))
	d, _ := NewDispatcher(store, WithClock(clk), WithAllowHTTP(true), WithAllowLoopbackForTesting(true))
	_, _ = d.PollOnce(ctx)

	if hits.Load() != 0 {
		t.Fatalf("expected 0 hits while another worker holds half-open probe")
	}
	deliv, _ := store.GetDelivery(ctx, ids[0])
	if deliv.Status != core.DeliveryPending || deliv.Attempts != 0 {
		t.Fatalf("deliv = %+v, want pending with 0 attempts", deliv)
	}
}

type halfOpenReclaimStore struct {
	*core.MemoryStore
	mu           sync.Mutex
	ep           core.Endpoint
	acquireCalls int
}

func (s *halfOpenReclaimStore) GetEndpoint(_ context.Context, id string) (core.Endpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id != s.ep.ID {
		return core.Endpoint{}, core.ErrEndpointNotFound
	}
	return s.ep, nil
}

func (s *halfOpenReclaimStore) TryAcquireHalfOpenProbe(_ context.Context, id string, now time.Time, probeLease time.Duration) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.acquireCalls++
	if id != s.ep.ID || s.ep.Status != core.EndpointActive {
		return false, nil
	}
	if s.ep.CircuitState != core.CircuitOpen && s.ep.CircuitState != core.CircuitHalfOpen {
		return false, nil
	}
	if s.ep.CircuitOpenUntil != nil && s.ep.CircuitOpenUntil.After(now) {
		return false, nil
	}
	until := now.UTC().Add(probeLease)
	s.ep.CircuitState = core.CircuitHalfOpen
	s.ep.CircuitOpenUntil = &until
	s.ep.UpdatedAt = now.UTC()
	return true, nil
}

func (s *halfOpenReclaimStore) RecordEndpointSuccess(_ context.Context, id string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id != s.ep.ID {
		return core.ErrEndpointNotFound
	}
	s.ep.ConsecutiveFailures = 0
	s.ep.CircuitState = core.CircuitClosed
	s.ep.CircuitOpenUntil = nil
	s.ep.UpdatedAt = now.UTC()
	return nil
}

func TestDispatcher_HalfOpenExpiredProbeLeaseRecovers(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 12, 27, 13, 45, 0, 0, time.UTC)
	clk := newFakeClock(start)

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	probeLease := 30 * time.Second
	probeUntil := start.Add(probeLease)
	store := &halfOpenReclaimStore{
		MemoryStore: core.NewMemoryStore(),
		ep: core.Endpoint{
			ID:                  "ep_wedged",
			URL:                 srv.URL,
			Secret:              "whsec_YQ==",
			Status:              core.EndpointActive,
			CircuitState:        core.CircuitHalfOpen,
			CircuitOpenUntil:    &probeUntil,
			ConsecutiveFailures: 3,
		},
	}

	ids, err := Enqueue(ctx, store, EnqueueRequest{
		EventType:   "e",
		EndpointID:  "ep_wedged",
		Payload:     []byte(`{"probe":true}`),
		MaxAttempts: 5,
	}, WithClock(clk))
	if err != nil {
		t.Fatalf("Enqueue err = %v", err)
	}

	d, err := NewDispatcher(
		store,
		WithClock(clk),
		WithLeaseDuration(probeLease),
		WithJitterFraction(0),
		WithAllowHTTP(true),
		WithAllowLoopbackForTesting(true),
	)
	if err != nil {
		t.Fatalf("NewDispatcher err = %v", err)
	}

	// Before probeLease expires, delivery is deferred and TryAcquireHalfOpenProbe is not called.
	_, err = d.PollOnce(ctx)
	if err != nil {
		t.Fatalf("PollOnce before expiry err = %v", err)
	}
	if hits.Load() != 0 || store.acquireCalls != 0 {
		t.Fatalf("expected 0 hits and 0 acquire calls before probeLease expiry, got hits=%d acquire=%d", hits.Load(), store.acquireCalls)
	}

	// Advance past probeLease expiry -> wedged half_open lease is reclaimed and recovers to closed.
	clk.Advance(probeLease + time.Second)
	_, err = d.PollOnce(ctx)
	if err != nil {
		t.Fatalf("PollOnce after expiry err = %v", err)
	}
	if hits.Load() != 1 || store.acquireCalls != 1 {
		t.Fatalf("expected 1 hit and 1 acquire call after probeLease expiry, got hits=%d acquire=%d", hits.Load(), store.acquireCalls)
	}

	ep, err := store.GetEndpoint(ctx, "ep_wedged")
	if err != nil {
		t.Fatalf("GetEndpoint err = %v", err)
	}
	if ep.CircuitState != core.CircuitClosed || ep.ConsecutiveFailures != 0 {
		t.Fatalf("endpoint = %+v, want closed with 0 consecutive failures", ep)
	}
	deliv, _ := store.GetDelivery(ctx, ids[0])
	if deliv.Status != core.DeliveryDelivered {
		t.Fatalf("delivery = %+v, want delivered", deliv)
	}
}

func TestDispatcher_AutoDisable(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 27, 14, 0, 0, 0, time.UTC))
	store := core.NewMemoryStore()

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()

	_ = store.CreateEndpoint(ctx, core.Endpoint{ID: "ep_ad", URL: srv.URL, Secret: "whsec_YQ==", Status: core.EndpointActive})
	id1, _ := Enqueue(ctx, store, EnqueueRequest{EventType: "e", EndpointID: "ep_ad", Payload: []byte(`1`), MaxAttempts: 5}, WithClock(clk))
	id2, _ := Enqueue(ctx, store, EnqueueRequest{EventType: "e", EndpointID: "ep_ad", Payload: []byte(`2`), MaxAttempts: 5}, WithClock(clk))

	d, _ := NewDispatcher(
		store,
		WithClock(clk),
		WithAllowHTTP(true),
		WithAllowLoopbackForTesting(true),
		WithBatchSize(1),
		WithBackoff(1*time.Second, 5*time.Second),
		WithJitterFraction(0),
		WithCircuitBreaker(0, 0),
		WithAutoDisableThreshold(2),
	)

	// Fail id1 once, then id2 once -> threshold 2 reached, endpoint auto-disabled.
	_, _ = d.PollOnce(ctx)
	_, _ = d.PollOnce(ctx)

	ep, _ := store.GetEndpoint(ctx, "ep_ad")
	if ep.Status != core.EndpointDisabled || ep.DisabledAt == nil || ep.DisabledReason == "" {
		t.Fatalf("endpoint = %+v, want disabled", ep)
	}

	// Next two polls (BatchSize=1) see disabled endpoint -> mark both dead without hitting server.
	clk.Advance(10 * time.Second)
	hitsBefore := hits.Load()
	_, _ = d.PollOnce(ctx)
	_, _ = d.PollOnce(ctx)
	if hits.Load() != hitsBefore {
		t.Fatalf("disabled endpoint should not receive HTTP request")
	}
	for _, id := range []string{id1[0], id2[0]} {
		deliv, _ := store.GetDelivery(ctx, id)
		if deliv.Status != core.DeliveryDead || deliv.LastError != "endpoint disabled" {
			t.Fatalf("delivery %s = %+v, want dead due to endpoint disabled", id, deliv)
		}
	}
}

func TestDispatcher_ReplayPruneAndRun(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 12, 27, 15, 0, 0, 0, time.UTC)
	clk := newFakeClock(start)
	store := core.NewMemoryStore()

	var shouldSucceed atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if shouldSucceed.Load() {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	_ = store.CreateEndpoint(ctx, core.Endpoint{ID: "ep_rp", URL: srv.URL, Secret: "whsec_YQ==", Status: core.EndpointActive})
	ids1, _ := Enqueue(ctx, store, EnqueueRequest{EventType: "e", EndpointID: "ep_rp", Payload: []byte(`1`), MaxAttempts: 1}, WithClock(clk))
	ids2, _ := Enqueue(ctx, store, EnqueueRequest{EventType: "e", EndpointID: "ep_rp", Payload: []byte(`2`), MaxAttempts: 1}, WithClock(clk))

	d, _ := NewDispatcher(
		store,
		WithClock(clk),
		WithAllowHTTP(true),
		WithAllowLoopbackForTesting(true),
		WithPollInterval(10*time.Millisecond),
		WithCircuitBreaker(0, 0),
	)
	_, _ = d.PollOnce(ctx)

	// Both deliveries are now dead.
	shouldSucceed.Store(true)
	if err := d.Replay(ctx, ids1[0]); err != nil {
		t.Fatalf("Replay err = %v", err)
	}
	replayed, err := d.ReplayDeadByEndpoint(ctx, "ep_rp", 10)
	if err != nil || replayed != 1 {
		t.Fatalf("ReplayDeadByEndpoint = %d, %v, want 1", replayed, err)
	}

	// Run dispatcher briefly to deliver both replayed deliveries.
	runCtx, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel()
	runErr := d.Run(runCtx)
	if !errors.Is(runErr, context.DeadlineExceeded) {
		t.Fatalf("Run err = %v, want DeadlineExceeded", runErr)
	}

	for _, id := range []string{ids1[0], ids2[0]} {
		deliv, err := store.GetDelivery(ctx, id)
		if err != nil || deliv.Status != core.DeliveryDelivered {
			t.Fatalf("delivery %s = %+v (err=%v), want delivered", id, deliv, err)
		}
	}

	// Seed inbound events: evt_old expired before start+48h, evt_fresh expires after start+48h.
	_, _ = store.RecordIfAbsent(ctx, "github", "evt_old", start.Add(-48*time.Hour), start.Add(-24*time.Hour))
	_, _ = store.RecordIfAbsent(ctx, "github", "evt_fresh", start, start.Add(72*time.Hour))

	clk.Advance(48 * time.Hour)
	if _, err := d.Prune(ctx, -time.Second, 100); err == nil {
		t.Fatal("expected error for negative olderThan in Prune")
	}
	res, err := d.Prune(ctx, 24*time.Hour, 100)
	if err != nil {
		t.Fatalf("Prune err = %v", err)
	}
	if res.Deliveries != 2 || res.Inbound != 1 {
		t.Fatalf("Prune result = %+v, want 2 deliveries and 1 inbound", res)
	}
}

func TestDispatcher_BoundedConcurrencyAndExpiredLeaseSkip(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 12, 27, 16, 0, 0, 0, time.UTC)
	clk := newFakeClock(start)
	store := core.NewMemoryStore()

	var (
		inFlight atomic.Int32
		maxSeen  atomic.Int32
		hits     atomic.Int32
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		cur := inFlight.Add(1)
		for {
			prev := maxSeen.Load()
			if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
				break
			}
		}
		time.Sleep(40 * time.Millisecond)
		inFlight.Add(-1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	_ = store.CreateEndpoint(ctx, core.Endpoint{
		ID:     "ep_conc",
		URL:    srv.URL,
		Secret: "whsec_YQ==",
		Status: core.EndpointActive,
	})
	for i := 0; i < 6; i++ {
		_, _ = Enqueue(ctx, store, EnqueueRequest{
			EventType:  "evt.conc",
			EndpointID: "ep_conc",
			Payload:    []byte(`{}`),
		}, WithClock(clk))
	}

	d, err := NewDispatcher(
		store,
		WithClock(clk),
		WithConcurrency(3),
		WithBatchSize(10),
		WithAllowHTTP(true),
		WithAllowLoopbackForTesting(true),
	)
	if err != nil {
		t.Fatalf("NewDispatcher: %v", err)
	}
	n, err := d.PollOnce(ctx)
	if err != nil || n != 6 {
		t.Fatalf("PollOnce = (%d, %v), want (6, nil)", n, err)
	}
	if maxSeen.Load() < 2 || maxSeen.Load() > 3 {
		t.Fatalf("expected bounded concurrency in [2,3], observed max in-flight %d", maxSeen.Load())
	}

	// Expired lease MUST be skipped without sending HTTP.
	hitsBefore := hits.Load()
	expired := start.Add(-time.Second)
	d.processDelivery(ctx, core.Delivery{
		ID:          "del_expired",
		EndpointID:  "ep_conc",
		EventType:   "evt.expired",
		Payload:     []byte(`{}`),
		Status:      core.DeliveryProcessing,
		LockedUntil: &expired,
		LockedBy:    d.workerID,
		MaxAttempts: 5,
	})
	if hits.Load() != hitsBefore {
		t.Fatalf("expected expired lease delivery to be skipped, hits=%d -> %d", hitsBefore, hits.Load())
	}
}

func TestDispatcher_GracefulShutdownDefersInFlightAndSemaphoreCancel(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 12, 27, 17, 0, 0, 0, time.UTC)
	clk := newFakeClock(start)
	store := core.NewMemoryStore()

	entered := make(chan struct{}, 10)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer srv.Close()
	defer close(release)

	_ = store.CreateEndpoint(ctx, core.Endpoint{
		ID:     "ep_shutdown",
		URL:    srv.URL,
		Secret: "whsec_YQ==",
		Status: core.EndpointActive,
	})
	ids, err := Enqueue(ctx, store, EnqueueRequest{
		EventType:   "evt.shutdown",
		EndpointID:  "ep_shutdown",
		Payload:     []byte(`{}`),
		MaxAttempts: 1,
	}, WithClock(clk))
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	d, err := NewDispatcher(
		store,
		WithClock(clk),
		WithConcurrency(1),
		WithCircuitBreaker(1, time.Minute),
		WithAllowHTTP(true),
		WithAllowLoopbackForTesting(true),
	)
	if err != nil {
		t.Fatalf("NewDispatcher: %v", err)
	}

	pollCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	var (
		n       int
		pollErr error
	)
	go func() {
		defer close(done)
		n, pollErr = d.PollOnce(pollCtx)
	}()

	<-entered
	cancel()
	<-done

	if pollErr != nil || n != 1 {
		t.Fatalf("PollOnce = (%d, %v), want (1, nil)", n, pollErr)
	}

	deliv, err := store.GetDelivery(ctx, ids[0])
	if err != nil {
		t.Fatalf("GetDelivery: %v", err)
	}
	if deliv.Status != core.DeliveryPending || deliv.Attempts != 0 || deliv.LastError != "worker shutting down" {
		t.Fatalf("expected deferred pending delivery with 0 attempts, got %+v", deliv)
	}
	ep, err := store.GetEndpoint(ctx, "ep_shutdown")
	if err != nil {
		t.Fatalf("GetEndpoint: %v", err)
	}
	if ep.CircuitState != core.CircuitClosed || ep.ConsecutiveFailures != 0 {
		t.Fatalf("expected circuit closed with 0 failures on shutdown, got %+v", ep)
	}
	attempts, err := store.ListAttempts(ctx, ids[0])
	if err != nil || len(attempts) != 0 {
		t.Fatalf("expected 0 recorded attempts on shutdown, got %+v (err=%v)", attempts, err)
	}

	// Semaphore cancellation: batch larger than concurrency must return actual dispatched count.
	for range 3 {
		_, _ = Enqueue(ctx, store, EnqueueRequest{
			EventType:   "evt.sem",
			EndpointID:  "ep_shutdown",
			Payload:     []byte(`{}`),
			MaxAttempts: 1,
		}, WithClock(clk))
	}
	d2, err := NewDispatcher(
		store,
		WithClock(clk),
		WithConcurrency(2),
		WithBatchSize(10),
		WithCircuitBreaker(1, time.Minute),
		WithAllowHTTP(true),
		WithAllowLoopbackForTesting(true),
	)
	if err != nil {
		t.Fatalf("NewDispatcher d2: %v", err)
	}
	pollCtx2, cancel2 := context.WithCancel(ctx)
	done2 := make(chan struct{})
	var (
		n2       int
		pollErr2 error
	)
	go func() {
		defer close(done2)
		n2, pollErr2 = d2.PollOnce(pollCtx2)
	}()
	<-entered
	<-entered
	cancel2()
	<-done2

	if pollErr2 != nil {
		t.Fatalf("PollOnce2 err: %v", pollErr2)
	}
	if n2 != 2 {
		t.Fatalf("PollOnce2 dispatched count = %d, want 2 (one concurrency-sized wave)", n2)
	}
	// The two in-flight deliveries are deferred back to pending without burning attempts; the
	// remaining deliveries were never claimed (waves are sized to concurrency) and stay untouched.
	all, err := store.ListDeliveries(ctx, core.DeliveryFilter{})
	if err != nil {
		t.Fatalf("ListDeliveries: %v", err)
	}
	deferred := 0
	for _, del := range all {
		if del.Status != core.DeliveryPending || del.Attempts != 0 {
			t.Fatalf("expected pending delivery with 0 attempts, got %+v", del)
		}
		if del.LastError == "worker shutting down" {
			deferred++
		}
	}
	if len(all) != 4 || deferred < 2 {
		t.Fatalf("expected 4 pending deliveries with >=2 deferred on shutdown, got total=%d deferred=%d", len(all), deferred)
	}
}

func TestEnqueueHeaderValidationNilPayloadAndEndpointStringRedaction(t *testing.T) {
	ctx := context.Background()
	store := core.NewMemoryStore()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	ep := core.Endpoint{
		ID:             "ep-sec",
		URL:            "https://example.com/hook",
		Secret:         "super-secret",
		PreviousSecret: "old-secret",
		EventTypes:     []string{"order.paid"},
		Status:         core.EndpointActive,
		CircuitState:   core.CircuitClosed,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if strings.Contains(ep.String(), "super-secret") || strings.Contains(ep.String(), "old-secret") {
		t.Fatalf("Endpoint.String leaked secrets: %s", ep.String())
	}
	if err := store.CreateEndpoint(ctx, ep); err != nil {
		t.Fatalf("CreateEndpoint: %v", err)
	}

	// Reject RFC-illegal header name and CTL value.
	if _, err := Enqueue(ctx, store, EnqueueRequest{
		EndpointID: "ep-sec",
		EventType:  "order.paid",
		Headers:    map[string]string{"X-Bad/Name": "ok"},
	}); err == nil {
		t.Fatal("expected RFC-illegal header name rejected")
	}
	if _, err := Enqueue(ctx, store, EnqueueRequest{
		EndpointID: "ep-sec",
		EventType:  "order.paid",
		Headers:    map[string]string{"X-Trace": "a\x00b"},
	}); err == nil {
		t.Fatal("expected CTL header value rejected")
	}

	// nil payload is normalized to non-nil empty byte slice.
	ids, err := Enqueue(ctx, store, EnqueueRequest{
		EndpointID: "ep-sec",
		EventType:  "order.paid",
		Payload:    nil,
	})
	if err != nil || len(ids) != 1 {
		t.Fatalf("Enqueue nil payload: ids=%v err=%v", ids, err)
	}
	del, err := store.GetDelivery(ctx, ids[0])
	if err != nil {
		t.Fatalf("GetDelivery: %v", err)
	}
	if del.Payload == nil {
		t.Fatal("expected normalized non-nil empty payload")
	}
}

type countingSuccessStore struct {
	*core.MemoryStore
	successCalls atomic.Int32
}

func (s *countingSuccessStore) RecordEndpointSuccess(ctx context.Context, id string, now time.Time) error {
	s.successCalls.Add(1)
	return s.MemoryStore.RecordEndpointSuccess(ctx, id, now)
}

func TestHealthyDeliverySkipsHotRowSuccessUpdateAndExpiredProbeIgnored(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))
	store := &countingSuccessStore{MemoryStore: core.NewMemoryStore()}
	_ = store.CreateEndpoint(ctx, core.Endpoint{
		ID:           "ep-hot",
		URL:          "https://example.com/hook",
		Secret:       "whsec_dGVzdA==",
		EventTypes:   []string{"order.paid"},
		Status:       core.EndpointActive,
		CircuitState: core.CircuitClosed,
		CreatedAt:    clk.Now(),
		UpdatedAt:    clk.Now(),
	})
	_, _ = Enqueue(ctx, store, EnqueueRequest{EndpointID: "ep-hot", EventType: "order.paid", Payload: []byte(`{}`)})

	disp, err := NewDispatcher(store,
		WithClock(clk),
		WithWorkerID("w-hot"),
		WithConcurrency(1),
		WithHTTPClient(&http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
		})}),
	)
	if err != nil {
		t.Fatalf("NewDispatcher: %v", err)
	}
	if _, err := disp.PollOnce(ctx); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	if got := store.successCalls.Load(); got != 0 {
		t.Fatalf("expected healthy steady-state 2xx delivery not to trigger RecordEndpointSuccess, got %d", got)
	}

	// Expired half-open probe must not reset circuit state.
	openUntil := clk.Now().Add(-time.Second)
	_ = store.UpdateEndpoint(ctx, core.Endpoint{
		ID:                  "ep-hot",
		URL:                 "https://example.com/hook",
		Secret:              "whsec_dGVzdA==",
		EventTypes:          []string{"order.paid"},
		Status:              core.EndpointActive,
		CircuitState:        core.CircuitOpen,
		CircuitOpenUntil:    &openUntil,
		ConsecutiveFailures: 3,
		CreatedAt:           clk.Now(),
		UpdatedAt:           clk.Now(),
	})
	_, _ = Enqueue(ctx, store, EnqueueRequest{EndpointID: "ep-hot", EventType: "order.paid", Payload: []byte(`{}`)})
	dispSlow, _ := NewDispatcher(store,
		WithClock(clk),
		WithWorkerID("w-slow"),
		WithConcurrency(1),
		WithLeaseDuration(10*time.Second),
		WithHTTPClient(&http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			clk.Advance(30 * time.Second) // exceed both delivery lease and probe lease
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
		})}),
	)
	if _, err := dispSlow.PollOnce(ctx); err != nil {
		t.Fatalf("PollOnce slow: %v", err)
	}
	if got := store.successCalls.Load(); got != 0 {
		t.Fatalf("expected expired half-open probe not to call RecordEndpointSuccess, got %d", got)
	}

	// Probe lease expired while delivery lease is STILL valid must NOT call RecordEndpointSuccess.
	openUntil2 := clk.Now().Add(-time.Second)
	_ = store.UpdateEndpoint(ctx, core.Endpoint{
		ID:                  "ep-hot",
		URL:                 "https://example.com/hook",
		Secret:              "whsec_dGVzdA==",
		EventTypes:          []string{"order.paid"},
		Status:              core.EndpointActive,
		CircuitState:        core.CircuitOpen,
		CircuitOpenUntil:    &openUntil2,
		ConsecutiveFailures: 3,
		CreatedAt:           clk.Now(),
		UpdatedAt:           clk.Now(),
	})
	_, _ = Enqueue(ctx, store, EnqueueRequest{EndpointID: "ep-hot", EventType: "order.paid", Payload: []byte(`{}`)})
	dispLongLease, _ := NewDispatcher(store,
		WithClock(clk),
		WithWorkerID("w-long"),
		WithConcurrency(1),
		WithLeaseDuration(2*time.Minute),
		WithHTTPClient(&http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			clk.Advance(45 * time.Second) // exceeds 30s probe lease, within 2m delivery lease
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
		})}),
	)
	if _, err := dispLongLease.PollOnce(ctx); err != nil {
		t.Fatalf("PollOnce long lease: %v", err)
	}
	if got := store.successCalls.Load(); got != 0 {
		t.Fatalf("expected expired probe lease (even with active delivery lease) not to call RecordEndpointSuccess, got %d", got)
	}

	// MarkDelivered error must NOT call RecordEndpointSuccess.
	failMarkStore := &markDeliveredErrStore{countingSuccessStore: store, err: errors.New("mark failed")}
	openUntil3 := clk.Now().Add(-time.Second)
	_ = store.UpdateEndpoint(ctx, core.Endpoint{
		ID:                  "ep-hot",
		URL:                 "https://example.com/hook",
		Secret:              "whsec_dGVzdA==",
		EventTypes:          []string{"order.paid"},
		Status:              core.EndpointActive,
		CircuitState:        core.CircuitOpen,
		CircuitOpenUntil:    &openUntil3,
		ConsecutiveFailures: 3,
		CreatedAt:           clk.Now(),
		UpdatedAt:           clk.Now(),
	})
	_, _ = Enqueue(ctx, store, EnqueueRequest{EndpointID: "ep-hot", EventType: "order.paid", Payload: []byte(`{}`)})
	dispMarkErr, _ := NewDispatcher(failMarkStore,
		WithClock(clk),
		WithWorkerID("w-markerr"),
		WithConcurrency(1),
		WithHTTPClient(&http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
		})}),
	)
	if _, err := dispMarkErr.PollOnce(ctx); err != nil {
		t.Fatalf("PollOnce markErr: %v", err)
	}
	if got := store.successCalls.Load(); got != 0 {
		t.Fatalf("expected MarkDelivered error not to call RecordEndpointSuccess, got %d", got)
	}
}

type markDeliveredErrStore struct {
	*countingSuccessStore
	err error
}

func (s *markDeliveredErrStore) MarkDelivered(context.Context, string, string, time.Time) error {
	return s.err
}

func (s *markDeliveredErrStore) MarkDeliveredFenced(context.Context, string, string, int, time.Time) error {
	return s.err
}

func TestDispatcherDefaultWorkerIDHasEntropy(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))
	store := core.NewMemoryStore()
	d1, err := NewDispatcher(store, WithClock(clk))
	if err != nil {
		t.Fatalf("NewDispatcher 1: %v", err)
	}
	d2, err := NewDispatcher(store, WithClock(clk))
	if err != nil {
		t.Fatalf("NewDispatcher 2: %v", err)
	}
	if d1.workerID == d2.workerID || len(d1.workerID) <= len("webhooks-")+12 {
		t.Fatalf("expected distinct full-entropy default workerIDs, got %q and %q", d1.workerID, d2.workerID)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}
