package core

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestMemoryStoreSQLParity(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	s := NewMemoryStore()

	if err := s.CreateEndpoint(ctx, Endpoint{ID: "a\x00", URL: "https://example.com"}); !errors.Is(err, ErrInvalidEndpoint) {
		t.Fatalf("NUL endpoint id = %v", err)
	}
	if err := s.CreateEndpoint(ctx, Endpoint{ID: strings.Repeat("x", 65), URL: "https://example.com"}); !errors.Is(err, ErrInvalidEndpoint) {
		t.Fatalf("long endpoint id = %v", err)
	}
	if err := s.InsertDeliveries(ctx, []Delivery{{EventType: "e"}}); !errors.Is(err, ErrInvalidDelivery) {
		t.Fatalf("missing endpoint id = %v", err)
	}
	if err := s.InsertDeliveries(ctx, []Delivery{{EndpointID: "ep"}}); !errors.Is(err, ErrInvalidDelivery) {
		t.Fatalf("missing event type = %v", err)
	}

	// Generated IDs, SanitizeUTF8 on last_error, duplicate PK rejected atomically.
	if err := s.InsertDeliveries(ctx, []Delivery{
		{EndpointID: "ep", EventType: "e", LastError: "bad\x00\xff", AvailableAt: now, CreatedAt: now},
		{ID: "dup", EndpointID: "ep", EventType: "e", AvailableAt: now, CreatedAt: now},
	}); err != nil {
		t.Fatal(err)
	}
	all, _ := s.ListDeliveries(ctx, DeliveryFilter{})
	if len(all) != 2 || all[0].ID == "" || strings.ContainsAny(all[0].LastError, "\x00") {
		t.Fatalf("unexpected deliveries: %+v", all)
	}
	err := s.InsertDeliveries(ctx, []Delivery{
		{ID: "fresh", EndpointID: "ep", EventType: "e"},
		{ID: "dup", EndpointID: "ep", EventType: "e"},
	})
	if err == nil {
		t.Fatal("expected duplicate primary key error")
	}
	if got, _ := s.ListDeliveries(ctx, DeliveryFilter{}); len(got) != 2 {
		t.Fatalf("failed batch must insert nothing, got %d rows", len(got))
	}

	// ClaimBatch guards and ordering.
	if _, err := s.ClaimBatch(ctx, "w", 5, 0, now); !errors.Is(err, ErrInvalidLeaseDuration) {
		t.Fatalf("zero lease = %v", err)
	}
	if _, err := s.ClaimBatch(ctx, "", 5, time.Second, now); !errors.Is(err, ErrEmptyWorkerID) {
		t.Fatalf("empty worker = %v", err)
	}
	claimed, err := s.ClaimBatch(ctx, "w", 5, time.Second, now)
	if err != nil || len(claimed) != 2 {
		t.Fatalf("claim = %v %v", claimed, err)
	}
	if claimed[0].ID > claimed[1].ID {
		t.Fatalf("claimed rows must be ordered by (available_at, id): %v, %v", claimed[0].ID, claimed[1].ID)
	}
	if err := s.MarkRetry(ctx, "dup", "w", "x\x00y", now); err != nil {
		t.Fatal(err)
	}
	if d, _ := s.GetDelivery(ctx, "dup"); strings.ContainsRune(d.LastError, 0) {
		t.Fatalf("last_error not sanitized: %q", d.LastError)
	}

	// Inbound and attempts.
	if _, err := s.RecordIfAbsent(ctx, "", "id", now, now.Add(time.Hour)); !errors.Is(err, ErrInvalidInboundEvent) {
		t.Fatalf("empty source = %v", err)
	}
	if _, err := s.RecordIfAbsent(ctx, "s", strings.Repeat("e", 256), now, now.Add(time.Hour)); !errors.Is(err, ErrInvalidInboundEvent) {
		t.Fatalf("long event id = %v", err)
	}
	if err := s.RecordAttempt(ctx, DeliveryAttempt{ID: "att", DeliveryID: "dup", ResponseBody: "a\x00"}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordAttempt(ctx, DeliveryAttempt{ID: "att", DeliveryID: "dup"}); err == nil {
		t.Fatal("expected duplicate attempt id error")
	}
	if atts, _ := s.ListAttempts(ctx, "dup"); len(atts) != 1 || strings.ContainsRune(atts[0].ResponseBody, 0) {
		t.Fatalf("unexpected attempts: %+v", atts)
	}
}

func TestMemoryStoreReleaseHalfOpenProbe(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	s := NewMemoryStore()
	_ = s.CreateEndpoint(ctx, Endpoint{ID: "ep", URL: "https://example.com", Status: EndpointActive, CircuitState: CircuitHalfOpen})
	_ = s.CreateEndpoint(ctx, Endpoint{ID: "closed", URL: "https://example.com", Status: EndpointActive, CircuitState: CircuitClosed})
	if err := s.ReleaseHalfOpenProbe(ctx, "ep", now); err != nil {
		t.Fatal(err)
	}
	ep, _ := s.GetEndpoint(ctx, "ep")
	if ep.CircuitState != CircuitOpen || ep.CircuitOpenUntil == nil || !ep.CircuitOpenUntil.Equal(now) {
		t.Fatalf("probe not released: %+v", ep)
	}
	if ok, _ := s.TryAcquireHalfOpenProbe(ctx, "ep", now, time.Minute); !ok {
		t.Fatal("released probe must be immediately re-acquirable")
	}
	_ = s.ReleaseHalfOpenProbe(ctx, "closed", now)
	if c, _ := s.GetEndpoint(ctx, "closed"); c.CircuitState != CircuitClosed {
		t.Fatalf("closed circuit must be untouched: %+v", c)
	}
}
