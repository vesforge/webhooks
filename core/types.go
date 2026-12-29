package core

import (
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// Clock supplies the current time for scheduling, leases, circuit cooldowns, and expiration.
type Clock interface {
	Now() time.Time
}

// RealClock returns wall-clock UTC time.
type RealClock struct{}

// Now returns the current UTC time.
func (RealClock) Now() time.Time {
	return time.Now().UTC()
}

// Sentinel errors returned by webhook core and store implementations.
var (
	ErrNilStore               = errors.New("webhooks: store is required")
	ErrDeadlockRetryExhausted = errors.New("webhooks: database deadlock retry exhausted")
	ErrEndpointNotFound       = errors.New("webhooks: endpoint not found")
	ErrEndpointAlreadyExists  = errors.New("webhooks: endpoint already exists")
	ErrDeliveryNotFound       = errors.New("webhooks: delivery not found")
	ErrInvalidEndpoint        = errors.New("webhooks: invalid endpoint")
	ErrEndpointDisabled       = errors.New("webhooks: endpoint is disabled")
	ErrCircuitOpen            = errors.New("webhooks: endpoint circuit is open")
	ErrEmptyEndpointID        = errors.New("webhooks: endpoint id is required")
	ErrEmptyURL               = errors.New("webhooks: endpoint url is required")
	ErrEmptyEventType         = errors.New("webhooks: event type is required")
	ErrEmptyWorkerID          = errors.New("webhooks: worker id is required")
	ErrEmptySecret            = errors.New("webhooks: endpoint secret is required")
	ErrNoMatchingEndpoints    = errors.New("webhooks: no matching active endpoints")
)

// EndpointStatus represents the administrative lifecycle state of a webhook endpoint.
type EndpointStatus string

const (
	// EndpointActive indicates the endpoint is eligible to receive webhook deliveries.
	EndpointActive EndpointStatus = "active"
	// EndpointDisabled indicates the endpoint is disabled and will not receive deliveries.
	EndpointDisabled EndpointStatus = "disabled"
)

// CircuitState represents the circuit breaker state for a webhook endpoint.
type CircuitState string

const (
	// CircuitClosed indicates deliveries proceed normally.
	CircuitClosed CircuitState = "closed"
	// CircuitOpen indicates deliveries are deferred until the cooldown window expires.
	CircuitOpen CircuitState = "open"
	// CircuitHalfOpen indicates a single probe delivery is in flight to test recovery.
	CircuitHalfOpen CircuitState = "half_open"
)

// DeliveryStatus represents the lifecycle state of an outbound webhook delivery.
type DeliveryStatus string

const (
	// DeliveryPending indicates the delivery is queued and awaiting claim or retry.
	DeliveryPending DeliveryStatus = "pending"
	// DeliveryProcessing indicates the delivery is leased to an active worker.
	DeliveryProcessing DeliveryStatus = "processing"
	// DeliveryDelivered indicates the delivery succeeded with a 2xx HTTP response.
	DeliveryDelivered DeliveryStatus = "delivered"
	// DeliveryDead indicates the delivery exhausted its attempts or targeted a disabled endpoint.
	DeliveryDead DeliveryStatus = "dead"
)

// Endpoint configures an outbound webhook destination, signing secrets, and circuit state.
type Endpoint struct {
	ID                      string
	URL                     string
	Secret                  string `json:"-"`
	PreviousSecret          string `json:"-"`
	PreviousSecretExpiresAt *time.Time
	EventTypes              []string
	Status                  EndpointStatus
	ConsecutiveFailures     int
	CircuitState            CircuitState
	CircuitOpenUntil        *time.Time
	DisabledAt              *time.Time
	DisabledReason          string
	Metadata                map[string]string
	CreatedAt               time.Time
	UpdatedAt               time.Time
}

// LogValue redacts signing secrets when an Endpoint is emitted to slog.
func (ep Endpoint) LogValue() slog.Value {
	secret := ""
	if ep.Secret != "" {
		secret = "[REDACTED]"
	}
	prevSecret := ""
	if ep.PreviousSecret != "" {
		prevSecret = "[REDACTED]"
	}
	return slog.GroupValue(
		slog.String("id", ep.ID),
		slog.String("url", ep.URL),
		slog.String("secret", secret),
		slog.String("previous_secret", prevSecret),
		slog.String("status", string(ep.Status)),
		slog.String("circuit_state", string(ep.CircuitState)),
		slog.Int("consecutive_failures", ep.ConsecutiveFailures),
	)
}

// String redacts signing secrets when an Endpoint is formatted with fmt.
func (ep Endpoint) String() string {
	secret := ""
	if ep.Secret != "" {
		secret = "[REDACTED]"
	}
	prevSecret := ""
	if ep.PreviousSecret != "" {
		prevSecret = "[REDACTED]"
	}
	return fmt.Sprintf("Endpoint{ID:%q URL:%q Secret:%q PreviousSecret:%q Status:%q CircuitState:%q ConsecutiveFailures:%d}",
		ep.ID, ep.URL, secret, prevSecret, ep.Status, ep.CircuitState, ep.ConsecutiveFailures)
}

// GoString redacts signing secrets for fmt's %#v verb.
func (ep Endpoint) GoString() string {
	return ep.String()
}

// Delivery represents a queued or processed outbound webhook delivery record.
type Delivery struct {
	ID          string
	EndpointID  string
	EventType   string
	Payload     []byte
	Headers     map[string]string
	Status      DeliveryStatus
	Attempts    int
	MaxAttempts int
	AvailableAt time.Time
	LockedUntil *time.Time
	LockedBy    string
	LastError   string
	CreatedAt   time.Time
	DeliveredAt *time.Time
}

// DeliveryAttempt records the outcome of a single outbound HTTP attempt.
type DeliveryAttempt struct {
	ID            string
	DeliveryID    string
	EndpointID    string
	AttemptNumber int
	StatusCode    int
	ResponseBody  string
	ErrorMessage  string
	DurationMs    int64
	CreatedAt     time.Time
}

// InboundEvent represents a deduplication marker for a verified inbound webhook.
type InboundEvent struct {
	Source     string
	EventID    string
	ReceivedAt time.Time
	ExpiresAt  time.Time
}

// EndpointFilter filters endpoint queries.
type EndpointFilter struct {
	Status    EndpointStatus
	EventType string
	Limit     int
	Offset    int
}

// DeliveryFilter filters delivery queries.
type DeliveryFilter struct {
	EndpointID string
	EventType  string
	Status     DeliveryStatus
	Limit      int
	Offset     int
}

// FailurePolicy configures circuit breaker and auto-disable thresholds on endpoint failures.
type FailurePolicy struct {
	FailureThreshold     int
	Cooldown             time.Duration
	AutoDisableThreshold int
	DisableReason        string
}

// FailureTransition describes the endpoint state change produced by applying a FailurePolicy.
type FailureTransition struct {
	Endpoint      Endpoint
	CircuitOpened bool
	AutoDisabled  bool
}

// Apply increments consecutive failures on ep and evaluates circuit-open and auto-disable rules.
// A failure while CircuitHalfOpen always re-opens the circuit when FailureThreshold > 0.
func (p FailurePolicy) Apply(ep Endpoint, now time.Time) FailureTransition {
	nowUTC := now.UTC()
	wasHalfOpen := ep.CircuitState == CircuitHalfOpen
	ep.ConsecutiveFailures++
	ep.UpdatedAt = nowUTC

	var tr FailureTransition
	if p.FailureThreshold > 0 && (wasHalfOpen || ep.ConsecutiveFailures >= p.FailureThreshold) {
		ep.CircuitState = CircuitOpen
		openUntil := nowUTC.Add(p.Cooldown)
		ep.CircuitOpenUntil = &openUntil
		tr.CircuitOpened = true
	}
	if p.AutoDisableThreshold > 0 && ep.Status != EndpointDisabled && ep.ConsecutiveFailures >= p.AutoDisableThreshold {
		ep.Status = EndpointDisabled
		disabledAt := nowUTC
		ep.DisabledAt = &disabledAt
		ep.DisabledReason = p.DisableReason
		tr.AutoDisabled = true
	}
	tr.Endpoint = ep
	return tr
}
