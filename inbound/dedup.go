package inbound

import (
	"context"
	"sync"
	"time"

	"github.com/vesforge/webhooks/core"
)

const defaultDedupTTL = 24 * time.Hour

// Deduplicator records verified inbound webhook event IDs to suppress duplicates.
type Deduplicator interface {
	RecordIfAbsent(ctx context.Context, source, eventID string, receivedAt, expiresAt time.Time) (bool, error)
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

// MemoryDeduplicator is an in-memory, concurrency-safe Deduplicator that evicts expired entries.
type MemoryDeduplicator struct {
	mu      sync.Mutex
	clock   core.Clock
	entries map[dedupKey]time.Time
}

var _ Deduplicator = (*MemoryDeduplicator)(nil)

// NewMemoryDeduplicator creates a new MemoryDeduplicator.
func NewMemoryDeduplicator(opts ...MemoryDedupOption) *MemoryDeduplicator {
	d := &MemoryDeduplicator{
		clock:   core.RealClock{},
		entries: make(map[dedupKey]time.Time),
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

	d.mu.Lock()
	defer d.mu.Unlock()

	for k, exp := range d.entries {
		if !exp.After(now) {
			delete(d.entries, k)
		}
	}

	k := dedupKey{source: source, eventID: eventID}
	if exp, ok := d.entries[k]; ok && exp.After(now) {
		return false, nil
	}

	d.entries[k] = expiresAt.UTC()
	return true, nil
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
