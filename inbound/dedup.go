package inbound

import (
	"container/heap"
	"context"
	"errors"
	"sync"
	"time"

	"github.com/vesforge/webhooks/core"
)

const (
	defaultDedupTTL              = 24 * time.Hour
	defaultMemoryDedupMaxEntries = 100_000
	dedupReleaseTimeout          = 5 * time.Second
	maxDedupSourceLen            = 128
	maxDedupEventIDLen           = 255
)

// ErrDedupCapacityExceeded is returned by MemoryDeduplicator when max entries is reached
// and no expired entries can be evicted.
var ErrDedupCapacityExceeded = errors.New("inbound: deduplicator capacity exceeded")

// Deduplicator records verified inbound webhook event IDs to suppress duplicates
// and releases markers when downstream processing fails transiently or panics.
type Deduplicator interface {
	RecordIfAbsent(ctx context.Context, source, eventID string, receivedAt, expiresAt time.Time) (bool, error)
	Delete(ctx context.Context, source, eventID string) error
}

// DedupOption configures deduplication behavior on a Verifier.
type DedupOption func(*dedupConfig)

type dedupConfig struct {
	source string
	ttl    time.Duration
}

// WithDedupSource overrides the deduplication source namespace (defaults to the verifier scheme).
func WithDedupSource(source string) DedupOption {
	return func(c *dedupConfig) {
		c.source = source
	}
}

// WithDedupTTL sets the deduplication retention TTL (defaults to 24 hours).
func WithDedupTTL(ttl time.Duration) DedupOption {
	return func(c *dedupConfig) {
		if ttl > 0 {
			c.ttl = ttl
		}
	}
}

type dedupKey struct {
	source  string
	eventID string
}

type expiryItem struct {
	key       dedupKey
	expiresAt time.Time
	index     int
}

type expiryMinHeap []*expiryItem

func (h expiryMinHeap) Len() int           { return len(h) }
func (h expiryMinHeap) Less(i, j int) bool { return h[i].expiresAt.Before(h[j].expiresAt) }
func (h expiryMinHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index = i
	h[j].index = j
}

func (h *expiryMinHeap) Push(x any) {
	item := x.(*expiryItem)
	item.index = len(*h)
	*h = append(*h, item)
}

func (h *expiryMinHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	item.index = -1
	*h = old[:n-1]
	return item
}

// MemoryDedupOption configures a MemoryDeduplicator.
type MemoryDedupOption func(*MemoryDeduplicator)

// WithMemoryDedupClock injects a Clock into MemoryDeduplicator.
func WithMemoryDedupClock(clock core.Clock) MemoryDedupOption {
	return func(d *MemoryDeduplicator) {
		if clock != nil {
			d.clock = clock
		}
	}
}

// WithMaxEntries bounds the maximum number of active entries retained by MemoryDeduplicator.
// Setting n <= 0 disables the entry cap.
func WithMaxEntries(n int) MemoryDedupOption {
	return func(d *MemoryDeduplicator) {
		d.maxEntries = n
	}
}

// MemoryDeduplicator is an in-memory, concurrency-safe Deduplicator that uses a min-heap
// for lazy expiration eviction and optional bounded capacity.
type MemoryDeduplicator struct {
	mu         sync.Mutex
	clock      core.Clock
	maxEntries int
	entries    map[dedupKey]*expiryItem
	expiries   expiryMinHeap
}

var _ Deduplicator = (*MemoryDeduplicator)(nil)

// NewMemoryDeduplicator creates a new MemoryDeduplicator.
func NewMemoryDeduplicator(opts ...MemoryDedupOption) *MemoryDeduplicator {
	d := &MemoryDeduplicator{
		clock:      core.RealClock{},
		maxEntries: defaultMemoryDedupMaxEntries,
		entries:    make(map[dedupKey]*expiryItem),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(d)
		}
	}
	return d
}

// RecordIfAbsent stores an event marker if it is absent or expired, returning true if recorded.
func (d *MemoryDeduplicator) RecordIfAbsent(_ context.Context, source, eventID string, receivedAt, expiresAt time.Time) (bool, error) {
	now := receivedAt.UTC()
	if now.IsZero() {
		now = d.clock.Now().UTC()
	}
	exp := expiresAt.UTC()

	d.mu.Lock()
	defer d.mu.Unlock()

	d.evictExpiredLocked(now)

	k := dedupKey{source: source, eventID: eventID}
	if existing, ok := d.entries[k]; ok {
		if existing.expiresAt.After(now) {
			return false, nil
		}
		existing.expiresAt = exp
		heap.Fix(&d.expiries, existing.index)
		return true, nil
	}

	if d.maxEntries > 0 && len(d.entries) >= d.maxEntries {
		return false, ErrDedupCapacityExceeded
	}

	item := &expiryItem{key: k, expiresAt: exp}
	d.entries[k] = item
	heap.Push(&d.expiries, item)
	return true, nil
}

// Delete removes a previously recorded deduplication marker so retries can be processed.
func (d *MemoryDeduplicator) Delete(_ context.Context, source, eventID string) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	k := dedupKey{source: source, eventID: eventID}
	if item, ok := d.entries[k]; ok {
		heap.Remove(&d.expiries, item.index)
		delete(d.entries, k)
	}
	return nil
}

func (d *MemoryDeduplicator) evictExpiredLocked(now time.Time) {
	for d.expiries.Len() > 0 {
		head := d.expiries[0]
		if head.expiresAt.After(now) {
			break
		}
		heap.Pop(&d.expiries)
		delete(d.entries, head.key)
	}
}

// StoreDeduplicator adapts a core.InboundStore to the Deduplicator interface.
type StoreDeduplicator struct {
	store core.InboundStore
}

var _ Deduplicator = (*StoreDeduplicator)(nil)

// NewStoreDeduplicator wraps a core.InboundStore as a Deduplicator.
func NewStoreDeduplicator(store core.InboundStore) (*StoreDeduplicator, error) {
	if store == nil {
		return nil, core.ErrNilStore
	}
	return &StoreDeduplicator{store: store}, nil
}

// RecordIfAbsent delegates deduplication persistence to the underlying core.InboundStore.
func (s *StoreDeduplicator) RecordIfAbsent(ctx context.Context, source, eventID string, receivedAt, expiresAt time.Time) (bool, error) {
	return s.store.RecordIfAbsent(ctx, source, eventID, receivedAt, expiresAt)
}

// Delete delegates marker removal to the underlying core.InboundStore.
func (s *StoreDeduplicator) Delete(ctx context.Context, source, eventID string) error {
	return s.store.DeleteInbound(ctx, source, eventID)
}
