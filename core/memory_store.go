package core

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"
)

var (
	_ Store                   = (*MemoryStore)(nil)
	_ FencedDeliveryStore     = (*MemoryStore)(nil)
	_ EndpointFailureResetter = (*MemoryStore)(nil)
	_ HalfOpenProbeReleaser   = (*MemoryStore)(nil)
)

type inboundKey struct {
	source  string
	eventID string
}

// MemoryStore is a concurrency-safe in-memory implementation of Store intended
// for unit tests and local development.
type MemoryStore struct {
	mu            sync.Mutex
	endpoints     map[string]Endpoint
	deliveries    map[string]Delivery
	deliveryOrder []string
	attempts      map[string][]DeliveryAttempt
	inbound       map[inboundKey]InboundEvent
}

// NewMemoryStore initializes a new MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		endpoints:  make(map[string]Endpoint),
		deliveries: make(map[string]Delivery),
		attempts:   make(map[string][]DeliveryAttempt),
		inbound:    make(map[inboundKey]InboundEvent),
	}
}

// CreateEndpoint persists a new endpoint, returning ErrEndpointAlreadyExists on duplicate IDs.
func (s *MemoryStore) CreateEndpoint(_ context.Context, ep Endpoint) error {
	if err := ValidateEndpoint(ep); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.endpoints[ep.ID]; exists {
		return ErrEndpointAlreadyExists
	}

	stored := cloneEndpoint(ep)
	stored.DisabledReason = SanitizeUTF8(stored.DisabledReason, 4096)
	if stored.Status == "" {
		stored.Status = EndpointActive
	}
	if stored.CircuitState == "" {
		stored.CircuitState = CircuitClosed
	}
	if stored.CreatedAt.IsZero() {
		stored.CreatedAt = time.Now().UTC()
	}
	if stored.UpdatedAt.IsZero() {
		stored.UpdatedAt = stored.CreatedAt
	}
	s.endpoints[stored.ID] = stored
	return nil
}

// GetEndpoint returns an endpoint by ID or ErrEndpointNotFound.
func (s *MemoryStore) GetEndpoint(_ context.Context, id string) (Endpoint, error) {
	if id == "" {
		return Endpoint{}, ErrEmptyEndpointID
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	ep, ok := s.endpoints[id]
	if !ok {
		return Endpoint{}, ErrEndpointNotFound
	}
	return cloneEndpoint(ep), nil
}

// ListEndpointsForEvent returns active endpoints subscribed to eventType (or all events) sorted by ID.
func (s *MemoryStore) ListEndpointsForEvent(_ context.Context, eventType string) ([]Endpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var matched []Endpoint
	for _, ep := range s.endpoints {
		if ep.Status != EndpointActive {
			continue
		}
		if len(ep.EventTypes) == 0 || slices.Contains(ep.EventTypes, eventType) {
			matched = append(matched, cloneEndpoint(ep))
		}
	}
	sort.Slice(matched, func(i, j int) bool {
		return matched[i].ID < matched[j].ID
	})
	return matched, nil
}

// UpdateEndpoint updates mutable configuration fields (URL, EventTypes, Metadata, UpdatedAt) of an existing endpoint.
func (s *MemoryStore) UpdateEndpoint(_ context.Context, ep Endpoint) error {
	if err := ValidateEndpoint(ep); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	existing, ok := s.endpoints[ep.ID]
	if !ok {
		return ErrEndpointNotFound
	}
	existing.URL = ep.URL
	existing.EventTypes = cloneStringSlice(ep.EventTypes)
	existing.Metadata = cloneStringMap(ep.Metadata)
	if ep.UpdatedAt.IsZero() {
		existing.UpdatedAt = time.Now().UTC()
	} else {
		existing.UpdatedAt = ep.UpdatedAt.UTC()
	}
	s.endpoints[ep.ID] = existing
	return nil
}

// RotateEndpointSecret promotes the current Secret to PreviousSecret with previousExpiresAt
// and installs newSecret as the active Secret.
func (s *MemoryStore) RotateEndpointSecret(_ context.Context, id, newSecret string, previousExpiresAt, now time.Time) (Endpoint, error) {
	if id == "" {
		return Endpoint{}, ErrEmptyEndpointID
	}
	if err := ValidateSecret(newSecret); err != nil {
		return Endpoint{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	ep, ok := s.endpoints[id]
	if !ok {
		return Endpoint{}, ErrEndpointNotFound
	}
	ep.PreviousSecret = ep.Secret
	if previousExpiresAt.IsZero() {
		ep.PreviousSecretExpiresAt = nil
	} else {
		exp := previousExpiresAt.UTC()
		ep.PreviousSecretExpiresAt = &exp
	}
	ep.Secret = newSecret
	if now.IsZero() {
		ep.UpdatedAt = time.Now().UTC()
	} else {
		ep.UpdatedAt = now.UTC()
	}
	s.endpoints[id] = ep
	return cloneEndpoint(ep), nil
}

// DeleteEndpoint removes an endpoint by ID, returning ErrEndpointNotFound if missing.
func (s *MemoryStore) DeleteEndpoint(_ context.Context, id string) error {
	if id == "" {
		return ErrEmptyEndpointID
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.endpoints[id]; !ok {
		return ErrEndpointNotFound
	}
	delete(s.endpoints, id)
	return nil
}

// ListEndpoints returns endpoints matching filter sorted by ID.
func (s *MemoryStore) ListEndpoints(_ context.Context, filter EndpointFilter) ([]Endpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var matched []Endpoint
	for _, ep := range s.endpoints {
		if filter.Status != "" && ep.Status != filter.Status {
			continue
		}
		if filter.EventType != "" && len(ep.EventTypes) > 0 && !slices.Contains(ep.EventTypes, filter.EventType) {
			continue
		}
		matched = append(matched, cloneEndpoint(ep))
	}
	sort.Slice(matched, func(i, j int) bool {
		return matched[i].ID < matched[j].ID
	})
	return applyEndpointSliceBounds(matched, filter.Offset, filter.Limit), nil
}

// RecordEndpointSuccess resets consecutive failures and closes the circuit breaker.
func (s *MemoryStore) RecordEndpointSuccess(_ context.Context, id string, now time.Time) error {
	if id == "" {
		return ErrEmptyEndpointID
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	ep, ok := s.endpoints[id]
	if !ok {
		return ErrEndpointNotFound
	}
	ep.ConsecutiveFailures = 0
	ep.CircuitState = CircuitClosed
	ep.CircuitOpenUntil = nil
	ep.UpdatedAt = now.UTC()
	s.endpoints[id] = ep
	return nil
}

// ResetEndpointFailures zeroes consecutive failures only while the circuit is closed.
// It never closes an open or half_open circuit.
func (s *MemoryStore) ResetEndpointFailures(_ context.Context, id string, now time.Time) error {
	if id == "" {
		return ErrEmptyEndpointID
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	ep, ok := s.endpoints[id]
	if !ok {
		return nil
	}
	if ep.CircuitState != CircuitClosed && ep.CircuitState != "" {
		return nil
	}
	if ep.ConsecutiveFailures == 0 {
		return nil
	}
	ep.ConsecutiveFailures = 0
	ep.UpdatedAt = now.UTC()
	s.endpoints[id] = ep
	return nil
}

// ReleaseHalfOpenProbe returns a half_open circuit to open so the probe can be re-acquired
// immediately, fenced on probeLeaseUntil.
func (s *MemoryStore) ReleaseHalfOpenProbe(_ context.Context, id string, probeLeaseUntil, now time.Time) error {
	if id == "" {
		return ErrEmptyEndpointID
	}
	if probeLeaseUntil.IsZero() {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	ep, ok := s.endpoints[id]
	if !ok {
		return nil
	}
	if ep.CircuitState != CircuitHalfOpen || ep.CircuitOpenUntil == nil {
		return nil
	}
	if !ep.CircuitOpenUntil.UTC().Truncate(time.Microsecond).Equal(probeLeaseUntil.UTC().Truncate(time.Microsecond)) {
		return nil
	}
	nowUTC := now.UTC()
	ep.CircuitState = CircuitOpen
	ep.CircuitOpenUntil = &nowUTC
	ep.UpdatedAt = nowUTC
	s.endpoints[id] = ep
	return nil
}

// RecordEndpointFailure atomically increments consecutive failures and applies policy.
func (s *MemoryStore) RecordEndpointFailure(_ context.Context, id string, policy FailurePolicy, now time.Time) (Endpoint, error) {
	if id == "" {
		return Endpoint{}, ErrEmptyEndpointID
	}
	policy.DisableReason = SanitizeUTF8(policy.DisableReason, 4096)
	s.mu.Lock()
	defer s.mu.Unlock()

	ep, ok := s.endpoints[id]
	if !ok {
		return Endpoint{}, ErrEndpointNotFound
	}

	tr := policy.Apply(ep, now)
	s.endpoints[id] = tr.Endpoint
	return cloneEndpoint(tr.Endpoint), nil
}

// TryAcquireHalfOpenProbe atomically transitions an active open circuit whose cooldown has elapsed,
// or an expired half_open probe lease, to half_open with a fresh probeLease.
func (s *MemoryStore) TryAcquireHalfOpenProbe(_ context.Context, id string, now time.Time, probeLease time.Duration) (bool, error) {
	if id == "" {
		return false, ErrEmptyEndpointID
	}
	if probeLease <= 0 {
		return false, ErrInvalidLeaseDuration
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	ep, ok := s.endpoints[id]
	if !ok {
		return false, nil
	}
	if ep.Status != EndpointActive || (ep.CircuitState != CircuitOpen && ep.CircuitState != CircuitHalfOpen) {
		return false, nil
	}
	if ep.CircuitOpenUntil != nil && ep.CircuitOpenUntil.After(now) {
		return false, nil
	}

	nowUTC := now.UTC()
	ep.CircuitState = CircuitHalfOpen
	until := nowUTC.Add(probeLease)
	ep.CircuitOpenUntil = &until
	ep.UpdatedAt = nowUTC
	s.endpoints[id] = ep
	return true, nil
}

// EnableEndpoint activates an endpoint and resets its failure counter and circuit state.
func (s *MemoryStore) EnableEndpoint(_ context.Context, id string, now time.Time) error {
	if id == "" {
		return ErrEmptyEndpointID
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	ep, ok := s.endpoints[id]
	if !ok {
		return ErrEndpointNotFound
	}
	ep.Status = EndpointActive
	ep.ConsecutiveFailures = 0
	ep.CircuitState = CircuitClosed
	ep.CircuitOpenUntil = nil
	ep.DisabledAt = nil
	ep.DisabledReason = ""
	ep.UpdatedAt = now.UTC()
	s.endpoints[id] = ep
	return nil
}

// DisableEndpoint disables an endpoint with an administrative reason.
func (s *MemoryStore) DisableEndpoint(_ context.Context, id, reason string, now time.Time) error {
	if id == "" {
		return ErrEmptyEndpointID
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	ep, ok := s.endpoints[id]
	if !ok {
		return ErrEndpointNotFound
	}
	nowUTC := now.UTC()
	ep.Status = EndpointDisabled
	ep.DisabledAt = &nowUTC
	ep.DisabledReason = SanitizeUTF8(reason, 4096)
	ep.UpdatedAt = nowUTC
	s.endpoints[id] = ep
	return nil
}

// InsertDeliveries stores one or more deliveries.
func (s *MemoryStore) InsertDeliveries(_ context.Context, deliveries []Delivery) error {
	if len(deliveries) == 0 {
		return nil
	}

	for _, d := range deliveries {
		if err := ValidateDelivery(d); err != nil {
			return err
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// Mirror SQL semantics: a duplicate primary key fails the whole batch atomically.
	prepared := make([]Delivery, 0, len(deliveries))
	seen := make(map[string]struct{}, len(deliveries))
	for _, d := range deliveries {
		stored := cloneDelivery(d)
		stored.LastError = SanitizeUTF8(stored.LastError, 4096)
		if stored.ID == "" {
			stored.ID = GenerateID(stored.CreatedAt)
		}
		if stored.Status == "" {
			stored.Status = DeliveryPending
		}
		if stored.MaxAttempts <= 0 {
			stored.MaxAttempts = 5
		}
		if stored.CreatedAt.IsZero() {
			stored.CreatedAt = time.Now().UTC()
		}
		if stored.AvailableAt.IsZero() {
			stored.AvailableAt = stored.CreatedAt
		}
		_, dup := seen[stored.ID]
		if _, exists := s.deliveries[stored.ID]; exists || dup {
			return fmt.Errorf("%w: duplicate delivery id %q", ErrInvalidDelivery, stored.ID)
		}
		seen[stored.ID] = struct{}{}
		prepared = append(prepared, stored)
	}
	for _, stored := range prepared {
		s.deliveryOrder = append(s.deliveryOrder, stored.ID)
		s.deliveries[stored.ID] = stored
	}
	return nil
}

// ClaimBatch leases up to limit ready deliveries (pending first, then expired processing leases).
func (s *MemoryStore) ClaimBatch(_ context.Context, workerID string, limit int, leaseDuration time.Duration, now time.Time) ([]Delivery, error) {
	if err := ValidateWorkerID(workerID); err != nil {
		return nil, err
	}
	if leaseDuration <= 0 {
		return nil, ErrInvalidLeaseDuration
	}
	if limit <= 0 {
		return nil, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	var pending, expired []Delivery
	for _, id := range s.deliveryOrder {
		d, ok := s.deliveries[id]
		if !ok {
			continue
		}
		if d.Status == DeliveryPending && !d.AvailableAt.After(now) {
			pending = append(pending, d)
		} else if d.Status == DeliveryProcessing && d.LockedUntil != nil && !d.LockedUntil.After(now) {
			expired = append(expired, d)
		}
	}

	sort.Slice(pending, func(i, j int) bool {
		if !pending[i].AvailableAt.Equal(pending[j].AvailableAt) {
			return pending[i].AvailableAt.Before(pending[j].AvailableAt)
		}
		return pending[i].ID < pending[j].ID
	})
	sort.Slice(expired, func(i, j int) bool {
		if !expired[i].LockedUntil.Equal(*expired[j].LockedUntil) {
			return expired[i].LockedUntil.Before(*expired[j].LockedUntil)
		}
		return expired[i].ID < expired[j].ID
	})

	candidates := pending
	if len(candidates) < limit {
		need := limit - len(candidates)
		if need > len(expired) {
			need = len(expired)
		}
		candidates = append(candidates, expired[:need]...)
	} else {
		candidates = candidates[:limit]
	}

	leaseEnd := now.UTC().Add(leaseDuration)
	claimed := make([]Delivery, 0, len(candidates))
	for _, d := range candidates {
		d.Status = DeliveryProcessing
		d.Attempts++
		d.LockedBy = workerID
		until := leaseEnd
		d.LockedUntil = &until
		s.deliveries[d.ID] = d
		claimed = append(claimed, cloneDelivery(d))
	}
	// Match the SQL stores: the claimed set is returned ordered by (available_at, id).
	sort.Slice(claimed, func(i, j int) bool {
		if !claimed[i].AvailableAt.Equal(claimed[j].AvailableAt) {
			return claimed[i].AvailableAt.Before(claimed[j].AvailableAt)
		}
		return claimed[i].ID < claimed[j].ID
	})
	return claimed, nil
}

// MarkDelivered transitions a leased delivery to DeliveryDelivered.
func (s *MemoryStore) MarkDelivered(_ context.Context, id, workerID string, deliveredAt time.Time) error {
	if workerID == "" {
		return ErrEmptyWorkerID
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	d, ok := s.deliveries[id]
	if !ok {
		return ErrDeliveryNotFound
	}
	if d.Status != DeliveryProcessing || d.LockedBy != workerID {
		return nil
	}
	ts := deliveredAt.UTC()
	d.Status = DeliveryDelivered
	d.LockedBy = ""
	d.LockedUntil = nil
	d.LastError = ""
	d.DeliveredAt = &ts
	s.deliveries[id] = d
	return nil
}

// MarkRetry releases a leased delivery back to pending with a future AvailableAt.
func (s *MemoryStore) MarkRetry(_ context.Context, id, workerID, errMsg string, nextAvailableAt time.Time) error {
	if workerID == "" {
		return ErrEmptyWorkerID
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	d, ok := s.deliveries[id]
	if !ok {
		return ErrDeliveryNotFound
	}
	if d.Status != DeliveryProcessing || d.LockedBy != workerID {
		return nil
	}
	d.Status = DeliveryPending
	d.LockedBy = ""
	d.LockedUntil = nil
	d.LastError = SanitizeUTF8(errMsg, 4096)
	d.AvailableAt = nextAvailableAt.UTC()
	s.deliveries[id] = d
	return nil
}

// RescheduleDeferred returns a leased delivery to pending without consuming an attempt.
func (s *MemoryStore) RescheduleDeferred(_ context.Context, id, workerID, reason string, nextAvailableAt time.Time) error {
	if workerID == "" {
		return ErrEmptyWorkerID
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	d, ok := s.deliveries[id]
	if !ok {
		return ErrDeliveryNotFound
	}
	if d.Status != DeliveryProcessing || d.LockedBy != workerID {
		return nil
	}
	d.Status = DeliveryPending
	d.LockedBy = ""
	d.LockedUntil = nil
	d.LastError = SanitizeUTF8(reason, 4096)
	d.AvailableAt = nextAvailableAt.UTC()
	if d.Attempts > 0 {
		d.Attempts--
	}
	s.deliveries[id] = d
	return nil
}

// MarkDead transitions a leased delivery to DeliveryDead.
func (s *MemoryStore) MarkDead(_ context.Context, id, workerID, errMsg string) error {
	if workerID == "" {
		return ErrEmptyWorkerID
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	d, ok := s.deliveries[id]
	if !ok {
		return ErrDeliveryNotFound
	}
	if d.Status != DeliveryProcessing || d.LockedBy != workerID {
		return nil
	}
	d.Status = DeliveryDead
	d.LockedBy = ""
	d.LockedUntil = nil
	d.LastError = SanitizeUTF8(errMsg, 4096)
	s.deliveries[id] = d
	return nil
}

// fencedLocked returns the delivery when it is still leased by workerID at the claimed attempt.
// Callers must hold s.mu.
func (s *MemoryStore) fencedLocked(id, workerID string, attempts int) (Delivery, error) {
	if workerID == "" {
		return Delivery{}, ErrEmptyWorkerID
	}
	d, ok := s.deliveries[id]
	if !ok || d.Status != DeliveryProcessing || d.LockedBy != workerID || d.Attempts != attempts {
		return Delivery{}, ErrLeaseLost
	}
	return d, nil
}

// MarkDeliveredFenced is MarkDelivered fenced on the claimed attempt counter.
func (s *MemoryStore) MarkDeliveredFenced(_ context.Context, id, workerID string, attempts int, deliveredAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.fencedLocked(id, workerID, attempts)
	if err != nil {
		return err
	}
	ts := deliveredAt.UTC()
	d.Status = DeliveryDelivered
	d.LockedBy = ""
	d.LockedUntil = nil
	d.LastError = ""
	d.DeliveredAt = &ts
	s.deliveries[id] = d
	return nil
}

// MarkRetryFenced is MarkRetry fenced on the claimed attempt counter.
func (s *MemoryStore) MarkRetryFenced(_ context.Context, id, workerID string, attempts int, errMsg string, nextAvailableAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.fencedLocked(id, workerID, attempts)
	if err != nil {
		return err
	}
	d.Status = DeliveryPending
	d.LockedBy = ""
	d.LockedUntil = nil
	d.LastError = SanitizeUTF8(errMsg, 4096)
	d.AvailableAt = nextAvailableAt.UTC()
	s.deliveries[id] = d
	return nil
}

// RescheduleDeferredFenced is RescheduleDeferred fenced on the claimed attempt counter.
func (s *MemoryStore) RescheduleDeferredFenced(_ context.Context, id, workerID string, attempts int, reason string, nextAvailableAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.fencedLocked(id, workerID, attempts)
	if err != nil {
		return err
	}
	d.Status = DeliveryPending
	d.LockedBy = ""
	d.LockedUntil = nil
	d.LastError = SanitizeUTF8(reason, 4096)
	d.AvailableAt = nextAvailableAt.UTC()
	if d.Attempts > 0 {
		d.Attempts--
	}
	s.deliveries[id] = d
	return nil
}

// MarkDeadFenced is MarkDead fenced on the claimed attempt counter.
func (s *MemoryStore) MarkDeadFenced(_ context.Context, id, workerID string, attempts int, errMsg string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.fencedLocked(id, workerID, attempts)
	if err != nil {
		return err
	}
	d.Status = DeliveryDead
	d.LockedBy = ""
	d.LockedUntil = nil
	d.LastError = SanitizeUTF8(errMsg, 4096)
	s.deliveries[id] = d
	return nil
}

// Replay resets a dead delivery back to pending, returning ErrDeliveryNotFound if missing or not dead.
func (s *MemoryStore) Replay(_ context.Context, deliveryID string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	d, ok := s.deliveries[deliveryID]
	if !ok || d.Status != DeliveryDead {
		return ErrDeliveryNotFound
	}
	d.Status = DeliveryPending
	d.Attempts = 0
	d.AvailableAt = now.UTC()
	d.LockedBy = ""
	d.LockedUntil = nil
	d.LastError = ""
	d.DeliveredAt = nil
	s.deliveries[deliveryID] = d
	return nil
}

// ReplayDeadByEndpoint resets up to limit dead deliveries (for endpointID, or all endpoints if empty) to pending.
func (s *MemoryStore) ReplayDeadByEndpoint(_ context.Context, endpointID string, limit int, now time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var candidates []string
	for _, id := range s.deliveryOrder {
		d, ok := s.deliveries[id]
		if !ok || d.Status != DeliveryDead {
			continue
		}
		if endpointID != "" && d.EndpointID != endpointID {
			continue
		}
		candidates = append(candidates, id)
	}
	slices.SortFunc(candidates, func(a, b string) int {
		da, db := s.deliveries[a], s.deliveries[b]
		if !da.CreatedAt.Equal(db.CreatedAt) {
			if da.CreatedAt.Before(db.CreatedAt) {
				return -1
			}
			return 1
		}
		if a < b {
			return -1
		}
		if a > b {
			return 1
		}
		return 0
	})

	var replayed int64
	nowUTC := now.UTC()
	for _, id := range candidates {
		if limit > 0 && int(replayed) >= limit {
			break
		}
		d := s.deliveries[id]
		d.Status = DeliveryPending
		d.Attempts = 0
		d.AvailableAt = nowUTC
		d.LockedBy = ""
		d.LockedUntil = nil
		d.LastError = ""
		d.DeliveredAt = nil
		s.deliveries[id] = d
		replayed++
	}
	return replayed, nil
}

// PruneDeliveries removes delivered records older than deliveredBefore and their recorded attempts.
func (s *MemoryStore) PruneDeliveries(_ context.Context, deliveredBefore time.Time, limit int) (int64, error) {
	if limit <= 0 {
		limit = 1000
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	var deleted int64
	kept := s.deliveryOrder[:0]
	for _, id := range s.deliveryOrder {
		d, ok := s.deliveries[id]
		if !ok {
			continue
		}
		if (limit <= 0 || int(deleted) < limit) &&
			d.Status == DeliveryDelivered &&
			d.DeliveredAt != nil &&
			d.DeliveredAt.Before(deliveredBefore) {
			delete(s.deliveries, id)
			delete(s.attempts, id)
			deleted++
			continue
		}
		kept = append(kept, id)
	}
	s.deliveryOrder = kept
	return deleted, nil
}

// GetDelivery returns a copy of a delivery by ID or ErrDeliveryNotFound.
func (s *MemoryStore) GetDelivery(_ context.Context, id string) (Delivery, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	d, ok := s.deliveries[id]
	if !ok {
		return Delivery{}, ErrDeliveryNotFound
	}
	return cloneDelivery(d), nil
}

// ListDeliveries returns deliveries matching filter ordered by created_at ASC, id ASC.
// Limit <= 0 defaults to DefaultListDeliveriesLimit; larger values are capped at MaxListDeliveriesLimit.
func (s *MemoryStore) ListDeliveries(_ context.Context, filter DeliveryFilter) ([]Delivery, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var matched []Delivery
	for _, id := range s.deliveryOrder {
		d, ok := s.deliveries[id]
		if !ok {
			continue
		}
		if filter.EndpointID != "" && d.EndpointID != filter.EndpointID {
			continue
		}
		if filter.EventType != "" && d.EventType != filter.EventType {
			continue
		}
		if filter.Status != "" && d.Status != filter.Status {
			continue
		}
		matched = append(matched, cloneDelivery(d))
	}
	sort.Slice(matched, func(i, j int) bool {
		if !matched[i].CreatedAt.Equal(matched[j].CreatedAt) {
			return matched[i].CreatedAt.Before(matched[j].CreatedAt)
		}
		return matched[i].ID < matched[j].ID
	})
	return applyDeliverySliceBounds(matched, filter.Offset, ClampDeliveryLimit(filter.Limit)), nil
}

// RecordAttempt appends an HTTP delivery attempt entry.
func (s *MemoryStore) RecordAttempt(_ context.Context, attempt DeliveryAttempt) error {
	if err := ValidateAttempt(attempt); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if attempt.ID == "" {
		attempt.ID = GenerateID(attempt.CreatedAt)
	}
	if attempt.CreatedAt.IsZero() {
		attempt.CreatedAt = time.Now().UTC()
	} else {
		attempt.CreatedAt = attempt.CreatedAt.UTC()
	}
	attempt.ResponseBody = SanitizeUTF8(attempt.ResponseBody, 4096)
	attempt.ErrorMessage = SanitizeUTF8(attempt.ErrorMessage, 4096)
	for _, list := range s.attempts {
		for _, existing := range list {
			if existing.ID == attempt.ID {
				return fmt.Errorf("webhooks: duplicate attempt id %q", attempt.ID)
			}
		}
	}
	s.attempts[attempt.DeliveryID] = append(s.attempts[attempt.DeliveryID], attempt)
	return nil
}

// ListAttempts returns attempts for deliveryID ordered chronologically by
// created_at ASC, attempt_number ASC, id ASC.
func (s *MemoryStore) ListAttempts(_ context.Context, deliveryID string) ([]DeliveryAttempt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	src := s.attempts[deliveryID]
	if len(src) == 0 {
		return nil, nil
	}
	out := make([]DeliveryAttempt, len(src))
	copy(out, src)
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		if out[i].AttemptNumber != out[j].AttemptNumber {
			return out[i].AttemptNumber < out[j].AttemptNumber
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// RecordIfAbsent stores an inbound deduplication marker if absent or expired, returning true if recorded.
func (s *MemoryStore) RecordIfAbsent(_ context.Context, source, eventID string, receivedAt, expiresAt time.Time) (bool, error) {
	if err := ValidateInboundKey(source, eventID); err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	k := inboundKey{source: source, eventID: eventID}
	if existing, ok := s.inbound[k]; ok && existing.ExpiresAt.After(receivedAt) {
		return false, nil
	}
	s.inbound[k] = InboundEvent{
		Source:     source,
		EventID:    eventID,
		ReceivedAt: receivedAt.UTC(),
		ExpiresAt:  expiresAt.UTC(),
	}
	return true, nil
}

// DeleteInbound removes an inbound deduplication marker so retries can be processed again.
func (s *MemoryStore) DeleteInbound(_ context.Context, source, eventID string) error {
	if err := ValidateInboundKey(source, eventID); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.inbound, inboundKey{source: source, eventID: eventID})
	return nil
}

// PruneInbound removes expired inbound deduplication markers older than expiredBefore.
func (s *MemoryStore) PruneInbound(_ context.Context, expiredBefore time.Time, limit int) (int64, error) {
	if limit <= 0 {
		limit = 1000
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	var deleted int64
	for k, ev := range s.inbound {
		if int(deleted) >= limit {
			break
		}
		if ev.ExpiresAt.Before(expiredBefore) {
			delete(s.inbound, k)
			deleted++
		}
	}
	return deleted, nil
}

func applyEndpointSliceBounds(items []Endpoint, offset, limit int) []Endpoint {
	if offset > 0 {
		if offset >= len(items) {
			return nil
		}
		items = items[offset:]
	}
	if limit > 0 && limit < len(items) {
		items = items[:limit]
	}
	return items
}

func applyDeliverySliceBounds(items []Delivery, offset, limit int) []Delivery {
	if offset > 0 {
		if offset >= len(items) {
			return nil
		}
		items = items[offset:]
	}
	if limit > 0 && limit < len(items) {
		items = items[:limit]
	}
	return items
}
