package inbound

import (
	"container/heap"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

type fixedDedupClock struct {
	now time.Time
}

func (c fixedDedupClock) Now() time.Time { return c.now }

func assertHeapInvariants(t *testing.T, d *MemoryDeduplicator) {
	t.Helper()
	if len(d.expiries) != len(d.entries) {
		t.Fatalf("invariant violated: len(expiries)=%d != len(entries)=%d", len(d.expiries), len(d.entries))
	}
	if d.maxEntries > 0 && len(d.entries) > d.maxEntries {
		t.Fatalf("invariant violated: len(entries)=%d > maxEntries=%d", len(d.entries), d.maxEntries)
	}
	for i, item := range d.expiries {
		if item == nil {
			t.Fatalf("invariant violated: nil heap item at index %d", i)
		}
		if item.index != i {
			t.Fatalf("invariant violated: heap item %v has index=%d, want %d", item.key, item.index, i)
		}
		if got, ok := d.entries[item.key]; !ok || got != item {
			t.Fatalf("invariant violated: map entry for %v does not match heap item at %d", item.key, i)
		}
	}
}

func TestMemoryDeduplicatorDeleteAndOverwriteInvariants(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	d := NewMemoryDeduplicator(
		WithMemoryDedupClock(fixedDedupClock{now: t0}),
		WithMaxEntries(5),
	)

	// Repeated RecordIfAbsent + Delete cycles must not leak heap items or trip capacity.
	for i := range 100 {
		id := fmt.Sprintf("evt-%d", i)
		ok, err := d.RecordIfAbsent(ctx, "stripe", id, t0, t0.Add(time.Minute))
		if err != nil || !ok {
			t.Fatalf("iter %d RecordIfAbsent = (%v, %v), want (true, nil)", i, ok, err)
		}
		assertHeapInvariants(t, d)

		if err := d.Delete(ctx, "stripe", id); err != nil {
			t.Fatalf("iter %d Delete: %v", i, err)
		}
		assertHeapInvariants(t, d)
		if len(d.entries) != 0 {
			t.Fatalf("iter %d expected empty map after Delete, got %d", i, len(d.entries))
		}
	}

	// Fill to capacity and verify Delete frees a slot cleanly while missing Deletes are safe.
	for i := range 5 {
		ok, err := d.RecordIfAbsent(ctx, "stripe", fmt.Sprintf("cap-%d", i), t0, t0.Add(time.Duration(i+1)*time.Minute))
		if err != nil || !ok {
			t.Fatalf("fill %d RecordIfAbsent = (%v, %v), want (true, nil)", i, ok, err)
		}
	}
	assertHeapInvariants(t, d)

	if ok, err := d.RecordIfAbsent(ctx, "stripe", "cap-overflow", t0, t0.Add(time.Minute)); ok || !errors.Is(err, ErrDedupCapacityExceeded) {
		t.Fatalf("expected ErrDedupCapacityExceeded, got (%v, %v)", ok, err)
	}
	if err := d.Delete(ctx, "stripe", "does-not-exist"); err != nil {
		t.Fatalf("Delete missing key: %v", err)
	}
	if err := d.Delete(ctx, "stripe", "cap-2"); err != nil {
		t.Fatalf("Delete middle key: %v", err)
	}
	assertHeapInvariants(t, d)

	ok, err := d.RecordIfAbsent(ctx, "stripe", "cap-replacement", t0, t0.Add(30*time.Second))
	if err != nil || !ok {
		t.Fatalf("replacement RecordIfAbsent = (%v, %v), want (true, nil)", ok, err)
	}
	assertHeapInvariants(t, d)

	// Defensively verify overwriting an expired entry still present in d.entries uses heap.Fix
	// and preserves len(entries) == len(expiries) <= maxEntries.
	d2 := NewMemoryDeduplicator(
		WithMemoryDedupClock(fixedDedupClock{now: t0}),
		WithMaxEntries(2),
	)
	k1 := dedupKey{source: "github", eventID: "active-earlier-expiry"}
	k2 := dedupKey{source: "github", eventID: "expired-later-in-heap"}
	// Construct a non-evicted scenario where k2 is expired relative to now yet sits behind k1.
	item1 := &expiryItem{key: k1, expiresAt: t0.Add(10 * time.Minute)}
	item2 := &expiryItem{key: k2, expiresAt: t0.Add(1 * time.Minute)}
	d2.entries[k1] = item1
	d2.entries[k2] = item2
	heap.Push(&d2.expiries, item2)
	heap.Push(&d2.expiries, item1)
	// Force item2 to be expired without evicting by advancing its expiry behind item1 while keeping item1 as head.
	item1.expiresAt = t0.Add(2 * time.Minute)
	item2.expiresAt = t0.Add(-1 * time.Second)
	// Put item1 at root artificially so evictExpiredLocked stops at item1.
	d2.expiries[0], d2.expiries[1] = item1, item2
	item1.index, item2.index = 0, 1

	ok, err = d2.RecordIfAbsent(ctx, k2.source, k2.eventID, t0, t0.Add(5*time.Minute))
	if err != nil || !ok {
		t.Fatalf("expired overwrite RecordIfAbsent = (%v, %v), want (true, nil)", ok, err)
	}
	assertHeapInvariants(t, d2)
	if !d2.entries[k2].expiresAt.Equal(t0.Add(5 * time.Minute)) {
		t.Fatalf("expected updated expiresAt, got %v", d2.entries[k2].expiresAt)
	}
}
