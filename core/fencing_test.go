package core

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestEndpointGoStringRedactsSecrets(t *testing.T) {
	ep := Endpoint{ID: "ep", Secret: "topsecret", PreviousSecret: "oldsecret"}
	s := fmt.Sprintf("%#v", ep)
	if strings.Contains(s, "topsecret") || strings.Contains(s, "oldsecret") {
		t.Fatalf("%%#v leaked secret: %s", s)
	}
}

func TestMemoryStoreFencedTransitions(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	s := NewMemoryStore()
	_ = s.CreateEndpoint(ctx, Endpoint{ID: "ep", URL: "https://example.com", Secret: "s", Status: EndpointActive})
	if err := s.InsertDeliveries(ctx, []Delivery{{ID: "d1", EndpointID: "ep", EventType: "e", Status: DeliveryPending, MaxAttempts: 3, AvailableAt: now, CreatedAt: now}}); err != nil {
		t.Fatal(err)
	}
	first, _ := s.ClaimBatch(ctx, "w1", 1, time.Second, now)
	if len(first) != 1 || first[0].Attempts != 1 {
		t.Fatalf("claim: %+v", first)
	}
	// Reclaim by another worker after lease expiry bumps attempts to 2.
	if second, _ := s.ClaimBatch(ctx, "w2", 1, time.Minute, now.Add(2*time.Second)); len(second) != 1 {
		t.Fatalf("reclaim: %+v", second)
	}
	if err := s.MarkDeliveredFenced(ctx, "d1", "w1", 1, now); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale worker MarkDeliveredFenced = %v, want ErrLeaseLost", err)
	}
	if err := s.MarkDeliveredFenced(ctx, "missing", "w1", 1, now); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("missing delivery MarkDeliveredFenced = %v, want ErrLeaseLost", err)
	}
	// Same worker id but stale attempt counter must also be fenced.
	if err := s.MarkRetryFenced(ctx, "d1", "w2", 1, "x", now); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale attempts MarkRetryFenced = %v, want ErrLeaseLost", err)
	}
	if err := s.RescheduleDeferredFenced(ctx, "d1", "w2", 2, "defer", now); err != nil {
		t.Fatalf("owner RescheduleDeferredFenced: %v", err)
	}
	d, _ := s.GetDelivery(ctx, "d1")
	if d.Status != DeliveryPending || d.Attempts != 1 {
		t.Fatalf("after reschedule: %+v", d)
	}
}

func TestMemoryStoreListDeliveriesDefaultAndMaxLimit(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	s := NewMemoryStore()
	total := MaxListDeliveriesLimit + 5
	ds := make([]Delivery, total)
	for i := range ds {
		ds[i] = Delivery{ID: fmt.Sprintf("d%06d", i), EndpointID: "ep", EventType: "e", Status: DeliveryPending, AvailableAt: now, CreatedAt: now}
	}
	if err := s.InsertDeliveries(ctx, ds); err != nil {
		t.Fatal(err)
	}
	got, _ := s.ListDeliveries(ctx, DeliveryFilter{})
	if len(got) != DefaultListDeliveriesLimit {
		t.Fatalf("default limit: got %d", len(got))
	}
	got, _ = s.ListDeliveries(ctx, DeliveryFilter{Limit: total})
	if len(got) != MaxListDeliveriesLimit {
		t.Fatalf("max cap: got %d", len(got))
	}
}
