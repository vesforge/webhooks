package core

import (
	"context"
	"errors"
	"time"
)

// ErrLeaseLost is returned by FencedDeliveryStore methods when the delivery is no longer
// leased by the caller (lease reclaimed, attempt counter changed, or status already transitioned).
var ErrLeaseLost = errors.New("webhooks: delivery lease lost")

// FencedDeliveryStore is an optional DeliveryStore extension whose transitions are fenced on
// the claimed attempt counter (as returned by ClaimBatch) in addition to locked_by.
// They return ErrLeaseLost when no row matched, so a worker whose lease was reclaimed by
// another worker cannot overwrite the new owner's state.
type FencedDeliveryStore interface {
	MarkDeliveredFenced(ctx context.Context, id, workerID string, attempts int, deliveredAt time.Time) error
	MarkRetryFenced(ctx context.Context, id, workerID string, attempts int, errMsg string, nextAvailableAt time.Time) error
	RescheduleDeferredFenced(ctx context.Context, id, workerID string, attempts int, reason string, nextAvailableAt time.Time) error
	MarkDeadFenced(ctx context.Context, id, workerID string, attempts int, errMsg string) error
}

// EndpointFailureResetter is an optional EndpointStore extension for non-probe successes.
// ResetEndpointFailures zeroes consecutive_failures only while the circuit is closed; it never
// closes an open or half_open circuit (only RecordEndpointSuccess, called by a half-open probe, does).
type EndpointFailureResetter interface {
	ResetEndpointFailures(ctx context.Context, id string, now time.Time) error
}

// HalfOpenProbeReleaser is an optional EndpointStore extension. ReleaseHalfOpenProbe returns a
// half_open circuit to open with circuit_open_until = now so the next delivery can immediately
// re-acquire the probe. It is fenced on probeLeaseUntil (the circuit_open_until set by
// TryAcquireHalfOpenProbe) so a stale worker cannot clobber another worker's active probe.
// It is a no-op unless the circuit is half_open and matches probeLeaseUntil.
type HalfOpenProbeReleaser interface {
	ReleaseHalfOpenProbe(ctx context.Context, id string, probeLeaseUntil, now time.Time) error
}

// ListDeliveries limits: DefaultListDeliveriesLimit applies when DeliveryFilter.Limit <= 0
// and MaxListDeliveriesLimit caps larger requests.
const (
	DefaultListDeliveriesLimit = 1000
	MaxListDeliveriesLimit     = 10000
)

// ClampDeliveryLimit normalizes a requested ListDeliveries limit.
func ClampDeliveryLimit(limit int) int {
	if limit <= 0 {
		return DefaultListDeliveriesLimit
	}
	return min(limit, MaxListDeliveriesLimit)
}

// EndpointStore manages outbound webhook endpoints and their circuit-breaker state.
type EndpointStore interface {
	CreateEndpoint(ctx context.Context, ep Endpoint) error
	GetEndpoint(ctx context.Context, id string) (Endpoint, error)
	UpdateEndpoint(ctx context.Context, ep Endpoint) error
	RotateEndpointSecret(ctx context.Context, id, newSecret string, previousExpiresAt, now time.Time) (Endpoint, error)
	DeleteEndpoint(ctx context.Context, id string) error
	ListEndpoints(ctx context.Context, filter EndpointFilter) ([]Endpoint, error)
	ListEndpointsForEvent(ctx context.Context, eventType string) ([]Endpoint, error)
	RecordEndpointSuccess(ctx context.Context, id string, now time.Time) error
	RecordEndpointFailure(ctx context.Context, id string, policy FailurePolicy, now time.Time) (Endpoint, error)
	TryAcquireHalfOpenProbe(ctx context.Context, id string, now time.Time, probeLease time.Duration) (bool, error)
	EnableEndpoint(ctx context.Context, id string, now time.Time) error
	DisableEndpoint(ctx context.Context, id, reason string, now time.Time) error
}

// DeliveryStore persists, leases, transitions, replays, and prunes outbound webhook deliveries.
type DeliveryStore interface {
	InsertDeliveries(ctx context.Context, deliveries []Delivery) error
	GetDelivery(ctx context.Context, id string) (Delivery, error)
	ListDeliveries(ctx context.Context, filter DeliveryFilter) ([]Delivery, error)
	ClaimBatch(ctx context.Context, workerID string, limit int, leaseDuration time.Duration, now time.Time) ([]Delivery, error)
	MarkDelivered(ctx context.Context, id, workerID string, deliveredAt time.Time) error
	MarkRetry(ctx context.Context, id, workerID, errMsg string, nextAvailableAt time.Time) error
	RescheduleDeferred(ctx context.Context, id, workerID, reason string, nextAvailableAt time.Time) error
	MarkDead(ctx context.Context, id, workerID, errMsg string) error
	Replay(ctx context.Context, deliveryID string, now time.Time) error
	ReplayDeadByEndpoint(ctx context.Context, endpointID string, limit int, now time.Time) (int64, error)
	PruneDeliveries(ctx context.Context, deliveredBefore time.Time, limit int) (int64, error)
}

// AttemptStore records and queries per-attempt HTTP delivery audit entries.
type AttemptStore interface {
	RecordAttempt(ctx context.Context, attempt DeliveryAttempt) error
	ListAttempts(ctx context.Context, deliveryID string) ([]DeliveryAttempt, error)
}

// InboundStore tracks verified inbound webhook event IDs for replay/duplicate suppression.
type InboundStore interface {
	RecordIfAbsent(ctx context.Context, source, eventID string, receivedAt, expiresAt time.Time) (bool, error)
	DeleteInbound(ctx context.Context, source, eventID string) error
	PruneInbound(ctx context.Context, expiredBefore time.Time, limit int) (int64, error)
}

// Store aggregates all persistence interfaces required by inbound and outbound webhook flows.
type Store interface {
	EndpointStore
	DeliveryStore
	AttemptStore
	InboundStore
}
