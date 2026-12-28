// Package outbound provides SSRF-hardened HTTP clients, Standard Webhooks v1
// signing, transactional enqueueing, and a concurrent delivery dispatcher.
package outbound

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/vesforge/webhooks/core"
)

const (
	defaultBatchSize        = 50
	defaultConcurrency      = 10
	defaultPollInterval     = 1 * time.Second
	defaultLeaseDuration    = 30 * time.Second
	defaultMaxAttempts      = 5
	defaultBaseBackoff      = 2 * time.Second
	defaultMaxBackoff       = 5 * time.Minute
	defaultJitterFraction   = 0.2
	defaultMaxResponseBytes = 64 * 1024
	defaultCircuitThreshold = 5
	defaultCircuitCooldown  = 1 * time.Minute
	maxCircuitDeferJitter   = 5 * time.Second
	postHTTPWriteTimeout    = 5 * time.Second
	maxStoredTextBytes      = 4096
)

// EnqueueRequest describes a webhook event to queue for one or all matching endpoints.
type EnqueueRequest struct {
	EventType   string
	EndpointID  string
	Payload     []byte
	Headers     map[string]string
	MaxAttempts int
	AvailableAt time.Time
}

type enqueueConfig struct {
	clock              core.Clock
	defaultMaxAttempts int
}

// EnqueueOption configures Enqueue behavior.
type EnqueueOption interface {
	applyEnqueue(*enqueueConfig)
}

type dispatcherConfig struct {
	workerID                string
	batchSize               int
	concurrency             int
	pollInterval            time.Duration
	leaseDuration           time.Duration
	defaultMaxAttempts      int
	baseBackoff             time.Duration
	maxBackoff              time.Duration
	jitterFraction          float64
	httpClient              *http.Client
	allowHTTP               bool
	allowLoopback           bool
	extraBlocked            []netip.Prefix
	requestTimeout          time.Duration
	maxResponseBytes        int64
	circuitFailureThreshold int
	circuitCooldown         time.Duration
	autoDisableThreshold    int
	clock                   core.Clock
	errorHandler            func(error)
	logger                  *slog.Logger
}

// DispatcherOption configures a Dispatcher.
type DispatcherOption interface {
	applyDispatcher(*dispatcherConfig)
}

// ClockOption configures the Clock used by Enqueue or Dispatcher.
type ClockOption interface {
	EnqueueOption
	DispatcherOption
}

// MaxAttemptsOption configures the default MaxAttempts used by Enqueue or Dispatcher.
type MaxAttemptsOption interface {
	EnqueueOption
	DispatcherOption
}

type dispatcherOptionFunc func(*dispatcherConfig)

func (f dispatcherOptionFunc) applyDispatcher(c *dispatcherConfig) {
	f(c)
}

type clockOption struct {
	clock core.Clock
}

func (o clockOption) applyDispatcher(c *dispatcherConfig) {
	if o.clock != nil {
		c.clock = o.clock
	}
}

func (o clockOption) applyEnqueue(c *enqueueConfig) {
	if o.clock != nil {
		c.clock = o.clock
	}
}

// WithClock overrides the clock used by Dispatcher or Enqueue.
func WithClock(c core.Clock) ClockOption {
	return clockOption{clock: c}
}

type defaultMaxAttemptsOption struct {
	n int
}

func (o defaultMaxAttemptsOption) applyDispatcher(c *dispatcherConfig) {
	if o.n > 0 {
		c.defaultMaxAttempts = o.n
	}
}

func (o defaultMaxAttemptsOption) applyEnqueue(c *enqueueConfig) {
	if o.n > 0 {
		c.defaultMaxAttempts = o.n
	}
}

// WithDefaultMaxAttempts sets the fallback MaxAttempts when Delivery.MaxAttempts <= 0.
func WithDefaultMaxAttempts(n int) MaxAttemptsOption {
	return defaultMaxAttemptsOption{n: n}
}

// WithWorkerID sets the worker identifier recorded on delivery leases.
func WithWorkerID(id string) DispatcherOption {
	return dispatcherOptionFunc(func(c *dispatcherConfig) {
		if id != "" {
			c.workerID = id
		}
	})
}

// WithBatchSize sets the maximum deliveries claimed per PollOnce call.
func WithBatchSize(n int) DispatcherOption {
	return dispatcherOptionFunc(func(c *dispatcherConfig) {
		if n > 0 {
			c.batchSize = n
		}
	})
}

// WithConcurrency sets the maximum number of deliveries processed concurrently inside PollOnce.
// Defaults to 10 when n <= 0.
func WithConcurrency(n int) DispatcherOption {
	return dispatcherOptionFunc(func(c *dispatcherConfig) {
		if n > 0 {
			c.concurrency = n
		}
	})
}

// WithErrorHandler registers a callback invoked when store operations fail during dispatch.
// The callback may be invoked concurrently from worker goroutines.
func WithErrorHandler(fn func(error)) DispatcherOption {
	return dispatcherOptionFunc(func(c *dispatcherConfig) {
		c.errorHandler = fn
	})
}

// WithLogger sets a structured logger for reporting dispatch store errors.
func WithLogger(logger *slog.Logger) DispatcherOption {
	return dispatcherOptionFunc(func(c *dispatcherConfig) {
		c.logger = logger
	})
}

// WithPollInterval sets the idle wait interval between PollOnce calls in Run.
func WithPollInterval(d time.Duration) DispatcherOption {
	return dispatcherOptionFunc(func(c *dispatcherConfig) {
		if d > 0 {
			c.pollInterval = d
		}
	})
}

// WithLeaseDuration sets the processing lease duration for ClaimBatch and half-open probes.
func WithLeaseDuration(d time.Duration) DispatcherOption {
	return dispatcherOptionFunc(func(c *dispatcherConfig) {
		if d > 0 {
			c.leaseDuration = d
		}
	})
}

// WithBackoff configures exponential retry backoff bounds.
func WithBackoff(base, maxDelay time.Duration) DispatcherOption {
	return dispatcherOptionFunc(func(c *dispatcherConfig) {
		if base > 0 {
			c.baseBackoff = base
		}
		if maxDelay > 0 {
			c.maxBackoff = maxDelay
		}
	})
}

// WithJitterFraction sets the symmetric retry jitter fraction in [0, 0.5].
func WithJitterFraction(frac float64) DispatcherOption {
	return dispatcherOptionFunc(func(c *dispatcherConfig) {
		if frac < 0 {
			frac = 0
		}
		if frac > 0.5 {
			frac = 0.5
		}
		c.jitterFraction = frac
	})
}

// WithHTTPClient overrides the HTTP client used by Dispatcher.
// ValidateTargetURL still runs on every delivery before invoking the client.
func WithHTTPClient(client *http.Client) DispatcherOption {
	return dispatcherOptionFunc(func(c *dispatcherConfig) {
		c.httpClient = client
	})
}

// WithMaxResponseBytes caps the number of response body bytes read per attempt.
func WithMaxResponseBytes(n int64) DispatcherOption {
	return dispatcherOptionFunc(func(c *dispatcherConfig) {
		if n > 0 {
			c.maxResponseBytes = n
		}
	})
}

// WithCircuitBreaker configures consecutive failure thresholds and cooldown duration.
// Setting failureThreshold <= 0 disables circuit opening.
func WithCircuitBreaker(failureThreshold int, cooldown time.Duration) DispatcherOption {
	return dispatcherOptionFunc(func(c *dispatcherConfig) {
		if failureThreshold < 0 {
			failureThreshold = 0
		}
		c.circuitFailureThreshold = failureThreshold
		if cooldown > 0 {
			c.circuitCooldown = cooldown
		}
	})
}

// WithAutoDisableThreshold disables an endpoint automatically after n consecutive failures.
// Setting n <= 0 disables automatic endpoint deactivation.
func WithAutoDisableThreshold(n int) DispatcherOption {
	return dispatcherOptionFunc(func(c *dispatcherConfig) {
		if n < 0 {
			n = 0
		}
		c.autoDisableThreshold = n
	})
}

// Enqueue resolves target endpoints for req and inserts pending deliveries into store,
// participating in any active caller transaction attached to ctx.
func Enqueue(ctx context.Context, store core.Store, req EnqueueRequest, opts ...EnqueueOption) ([]string, error) {
	if store == nil {
		return nil, core.ErrNilStore
	}
	if req.EventType == "" {
		return nil, core.ErrEmptyEventType
	}
	for k, v := range req.Headers {
		if err := validateHeaderPair(k, v); err != nil {
			return nil, err
		}
	}

	cfg := enqueueConfig{
		clock:              core.RealClock{},
		defaultMaxAttempts: defaultMaxAttempts,
	}
	for _, opt := range opts {
		if opt != nil {
			opt.applyEnqueue(&cfg)
		}
	}

	now := cfg.clock.Now().UTC()
	maxAttempts := req.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = cfg.defaultMaxAttempts
	}
	availableAt := req.AvailableAt
	if availableAt.IsZero() {
		availableAt = now
	} else {
		availableAt = availableAt.UTC()
	}

	var endpoints []core.Endpoint
	if req.EndpointID != "" {
		ep, err := store.GetEndpoint(ctx, req.EndpointID)
		if err != nil {
			return nil, err
		}
		if ep.Status == core.EndpointDisabled {
			return nil, core.ErrEndpointDisabled
		}
		endpoints = []core.Endpoint{ep}
	} else {
		matched, err := store.ListEndpointsForEvent(ctx, req.EventType)
		if err != nil {
			return nil, err
		}
		if len(matched) == 0 {
			return nil, core.ErrNoMatchingEndpoints
		}
		endpoints = matched
	}

	deliveries := make([]core.Delivery, 0, len(endpoints))
	ids := make([]string, 0, len(endpoints))
	payload := slices.Clone(req.Payload)
	if payload == nil {
		payload = []byte{}
	}
	for _, ep := range endpoints {
		id := core.GenerateID(now)
		deliveries = append(deliveries, core.Delivery{
			ID:          id,
			EndpointID:  ep.ID,
			EventType:   req.EventType,
			Payload:     slices.Clone(payload),
			Headers:     maps.Clone(req.Headers),
			Status:      core.DeliveryPending,
			Attempts:    0,
			MaxAttempts: maxAttempts,
			AvailableAt: availableAt,
			CreatedAt:   now,
		})
		ids = append(ids, id)
	}

	if err := store.InsertDeliveries(ctx, deliveries); err != nil {
		return nil, err
	}
	return ids, nil
}

func validateHeaderPair(key, val string) error {
	if key == "" {
		return errors.New("outbound: header name must not be empty")
	}
	for i := 0; i < len(key); i++ {
		if !isHeaderTokenChar(key[i]) {
			return fmt.Errorf("outbound: invalid header name %q", key)
		}
	}
	for i := 0; i < len(val); i++ {
		c := val[i]
		if (c < 0x20 && c != '\t') || c == 0x7f {
			return fmt.Errorf("outbound: header %q value contains disallowed control character", key)
		}
	}
	return nil
}

// isHeaderTokenChar checks RFC 9110 tchar.
func isHeaderTokenChar(c byte) bool {
	if (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') {
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}
	return false
}

// PruneResult summarizes records deleted by Dispatcher.Prune.
type PruneResult struct {
	Deliveries int64
	Inbound    int64
}

// Dispatcher claims and delivers queued outbound webhooks with retries,
// SSRF protection, Standard Webhooks signing, circuit breaking, and DLQ handling.
type Dispatcher struct {
	store                   core.Store
	workerID                string
	batchSize               int
	concurrency             int
	pollInterval            time.Duration
	leaseDuration           time.Duration
	defaultMaxAttempts      int
	baseBackoff             time.Duration
	maxBackoff              time.Duration
	jitterFraction          float64
	httpClient              *http.Client
	allowHTTP               bool
	allowLoopback           bool
	extraBlocked            []netip.Prefix
	maxResponseBytes        int64
	circuitFailureThreshold int
	circuitCooldown         time.Duration
	autoDisableThreshold    int
	clock                   core.Clock
	errorHandler            func(error)
	logger                  *slog.Logger
}

// NewDispatcher constructs a Dispatcher configured by opts.
func NewDispatcher(store core.Store, opts ...DispatcherOption) (*Dispatcher, error) {
	if store == nil {
		return nil, core.ErrNilStore
	}

	cfg := dispatcherConfig{
		batchSize:               defaultBatchSize,
		concurrency:             defaultConcurrency,
		pollInterval:            defaultPollInterval,
		leaseDuration:           defaultLeaseDuration,
		defaultMaxAttempts:      defaultMaxAttempts,
		baseBackoff:             defaultBaseBackoff,
		maxBackoff:              defaultMaxBackoff,
		jitterFraction:          defaultJitterFraction,
		requestTimeout:          10 * time.Second,
		maxResponseBytes:        defaultMaxResponseBytes,
		circuitFailureThreshold: defaultCircuitThreshold,
		circuitCooldown:         defaultCircuitCooldown,
		clock:                   core.RealClock{},
	}
	for _, opt := range opts {
		if opt != nil {
			opt.applyDispatcher(&cfg)
		}
	}

	if cfg.workerID == "" {
		cfg.workerID = "webhooks-" + core.GenerateID(cfg.clock.Now())[:12]
	}
	if cfg.concurrency <= 0 {
		cfg.concurrency = defaultConcurrency
	}
	if cfg.maxBackoff < cfg.baseBackoff {
		cfg.maxBackoff = cfg.baseBackoff
	}
	if cfg.httpClient == nil {
		clientOpts := []ClientOption{
			WithAllowHTTP(cfg.allowHTTP),
			WithAllowLoopbackForTesting(cfg.allowLoopback),
			WithRequestTimeout(cfg.requestTimeout),
		}
		if len(cfg.extraBlocked) > 0 {
			clientOpts = append(clientOpts, WithBlockedCIDRs(cfg.extraBlocked...))
		}
		cfg.httpClient = SafeClient(clientOpts...)
	}

	return &Dispatcher{
		store:                   store,
		workerID:                cfg.workerID,
		batchSize:               cfg.batchSize,
		concurrency:             cfg.concurrency,
		pollInterval:            cfg.pollInterval,
		leaseDuration:           cfg.leaseDuration,
		defaultMaxAttempts:      cfg.defaultMaxAttempts,
		baseBackoff:             cfg.baseBackoff,
		maxBackoff:              cfg.maxBackoff,
		jitterFraction:          cfg.jitterFraction,
		httpClient:              cfg.httpClient,
		allowHTTP:               cfg.allowHTTP,
		allowLoopback:           cfg.allowLoopback,
		extraBlocked:            slices.Clone(cfg.extraBlocked),
		maxResponseBytes:        cfg.maxResponseBytes,
		circuitFailureThreshold: cfg.circuitFailureThreshold,
		circuitCooldown:         cfg.circuitCooldown,
		autoDisableThreshold:    cfg.autoDisableThreshold,
		clock:                   cfg.clock,
		errorHandler:            cfg.errorHandler,
		logger:                  cfg.logger,
	}, nil
}

// Run polls and processes deliveries continuously until ctx is cancelled.
func (d *Dispatcher) Run(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		processed, err := d.PollOnce(ctx)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if err != nil {
			d.reportError(err)
		}
		if err == nil && processed >= d.batchSize {
			continue
		}

		timer := time.NewTimer(d.pollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// PollOnce claims up to batchSize ready deliveries and executes them with bounded concurrency.
func (d *Dispatcher) PollOnce(ctx context.Context) (int, error) {
	now := d.clock.Now().UTC()
	batch, err := d.store.ClaimBatch(ctx, d.workerID, d.batchSize, d.leaseDuration, now)
	if err != nil {
		return 0, err
	}
	if len(batch) == 0 {
		return 0, nil
	}

	workers := d.concurrency
	if workers <= 0 {
		workers = defaultConcurrency
	}
	if workers == 1 || len(batch) == 1 {
		dispatched := 0
		for i, delivery := range batch {
			if ctx.Err() != nil {
				d.deferUnstarted(ctx, batch[i:])
				break
			}
			dispatched++
			d.processDelivery(ctx, delivery)
		}
		return dispatched, nil
	}

	sem := make(chan struct{}, min(workers, len(batch)))
	var wg sync.WaitGroup
	dispatched := 0
	for i, delivery := range batch {
		if ctx.Err() != nil {
			d.deferUnstarted(ctx, batch[i:])
			wg.Wait()
			return dispatched, nil
		}
		select {
		case <-ctx.Done():
			d.deferUnstarted(ctx, batch[i:])
			wg.Wait()
			return dispatched, nil
		case sem <- struct{}{}:
		}
		dispatched++
		wg.Add(1)
		go func(del core.Delivery) {
			defer wg.Done()
			defer func() { <-sem }()
			d.processDelivery(ctx, del)
		}(delivery)
	}
	wg.Wait()
	return dispatched, nil
}

func (d *Dispatcher) deferUnstarted(ctx context.Context, deliveries []core.Delivery) {
	if len(deliveries) == 0 {
		return
	}
	writeCtx, cancel := d.writeContext(ctx)
	defer cancel()
	now := d.clock.Now().UTC()
	for _, del := range deliveries {
		d.reportError(d.store.RescheduleDeferred(writeCtx, del.ID, d.workerID, "worker shutting down", now))
	}
}

// Replay resets a single dead delivery back to pending.
func (d *Dispatcher) Replay(ctx context.Context, deliveryID string) error {
	return d.store.Replay(ctx, deliveryID, d.clock.Now().UTC())
}

// ReplayDeadByEndpoint resets up to limit dead deliveries for endpointID (or all endpoints when empty).
func (d *Dispatcher) ReplayDeadByEndpoint(ctx context.Context, endpointID string, limit int) (int64, error) {
	return d.store.ReplayDeadByEndpoint(ctx, endpointID, limit, d.clock.Now().UTC())
}

// PruneDeliveries deletes delivered deliveries (and recorded attempts) older than deliveredBefore.
func (d *Dispatcher) PruneDeliveries(ctx context.Context, deliveredBefore time.Time, limit int) (int64, error) {
	return d.store.PruneDeliveries(ctx, deliveredBefore.UTC(), limit)
}

// PruneInbound deletes expired inbound deduplication markers older than expiredBefore.
func (d *Dispatcher) PruneInbound(ctx context.Context, expiredBefore time.Time, limit int) (int64, error) {
	return d.store.PruneInbound(ctx, expiredBefore.UTC(), limit)
}

// Prune deletes delivered deliveries older than olderThan and inbound markers expired as of now.
func (d *Dispatcher) Prune(ctx context.Context, olderThan time.Duration, limit int) (PruneResult, error) {
	if olderThan < 0 {
		return PruneResult{}, errors.New("outbound: olderThan must be non-negative")
	}
	now := d.clock.Now().UTC()
	deliveryCutoff := now.Add(-olderThan)
	deliveriesDeleted, err := d.store.PruneDeliveries(ctx, deliveryCutoff, limit)
	if err != nil {
		return PruneResult{}, err
	}
	inboundDeleted, err := d.store.PruneInbound(ctx, now, limit)
	if err != nil {
		return PruneResult{Deliveries: deliveriesDeleted}, err
	}
	return PruneResult{
		Deliveries: deliveriesDeleted,
		Inbound:    inboundDeleted,
	}, nil
}

func (d *Dispatcher) reportError(err error) {
	if err == nil {
		return
	}
	if d.errorHandler != nil {
		d.errorHandler(err)
	}
	if d.logger != nil {
		d.logger.Warn("webhook dispatcher store error", slog.String("error", err.Error()))
	}
}

func (d *Dispatcher) writeContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithTimeout(context.WithoutCancel(ctx), postHTTPWriteTimeout)
}

func (d *Dispatcher) circuitDeferJitter() time.Duration {
	if d.jitterFraction <= 0 {
		return 0
	}
	return time.Duration(rand.Int64N(int64(maxCircuitDeferJitter) + 1))
}

func (d *Dispatcher) processDelivery(ctx context.Context, delivery core.Delivery) {
	if ctx.Err() != nil {
		writeCtx, cancel := d.writeContext(ctx)
		defer cancel()
		d.reportError(d.store.RescheduleDeferred(writeCtx, delivery.ID, d.workerID, "worker shutting down", d.clock.Now().UTC()))
		return
	}
	now := d.clock.Now().UTC()
	if delivery.LockedUntil != nil && !delivery.LockedUntil.After(now) {
		return
	}
	if delivery.MaxAttempts <= 0 {
		delivery.MaxAttempts = d.defaultMaxAttempts
	}

	ep, err := d.store.GetEndpoint(ctx, delivery.EndpointID)
	if err != nil {
		writeCtx, cancel := d.writeContext(ctx)
		defer cancel()
		if errors.Is(err, core.ErrEndpointNotFound) {
			d.reportError(d.store.MarkDead(writeCtx, delivery.ID, d.workerID, core.SanitizeUTF8(err.Error(), maxStoredTextBytes)))
			return
		}
		d.reportError(d.store.RescheduleDeferred(writeCtx, delivery.ID, d.workerID, core.SanitizeUTF8(err.Error(), maxStoredTextBytes), now.Add(d.backoffWithJitter(delivery.Attempts))))
		return
	}

	if ep.Status == core.EndpointDisabled {
		writeCtx, cancel := d.writeContext(ctx)
		defer cancel()
		d.reportError(d.store.MarkDead(writeCtx, delivery.ID, d.workerID, "endpoint disabled"))
		return
	}

	isHalfOpenProbe := false
	var probeLeaseUntil time.Time
	switch ep.CircuitState {
	case core.CircuitOpen:
		if ep.CircuitOpenUntil != nil && ep.CircuitOpenUntil.After(now) {
			writeCtx, cancel := d.writeContext(ctx)
			defer cancel()
			d.reportError(d.store.RescheduleDeferred(writeCtx, delivery.ID, d.workerID, "circuit open", ep.CircuitOpenUntil.UTC().Add(d.circuitDeferJitter())))
			return
		}
		acquired, probeErr := d.store.TryAcquireHalfOpenProbe(ctx, ep.ID, now, d.leaseDuration)
		if probeErr != nil || !acquired {
			d.reportError(probeErr)
			writeCtx, cancel := d.writeContext(ctx)
			defer cancel()
			d.reportError(d.store.RescheduleDeferred(writeCtx, delivery.ID, d.workerID, "circuit half-open probe in progress", now.Add(d.leaseDuration).Add(d.circuitDeferJitter())))
			return
		}
		isHalfOpenProbe = true
		probeLeaseUntil = now.Add(d.leaseDuration)
	case core.CircuitHalfOpen:
		if ep.CircuitOpenUntil != nil && ep.CircuitOpenUntil.After(now) {
			writeCtx, cancel := d.writeContext(ctx)
			defer cancel()
			d.reportError(d.store.RescheduleDeferred(writeCtx, delivery.ID, d.workerID, "circuit half-open probe in progress", ep.CircuitOpenUntil.UTC().Add(d.circuitDeferJitter())))
			return
		}
		acquired, probeErr := d.store.TryAcquireHalfOpenProbe(ctx, ep.ID, now, d.leaseDuration)
		if probeErr != nil || !acquired {
			d.reportError(probeErr)
			writeCtx, cancel := d.writeContext(ctx)
			defer cancel()
			d.reportError(d.store.RescheduleDeferred(writeCtx, delivery.ID, d.workerID, "circuit half-open probe in progress", now.Add(d.leaseDuration).Add(d.circuitDeferJitter())))
			return
		}
		isHalfOpenProbe = true
		probeLeaseUntil = now.Add(d.leaseDuration)
	}

	if ctx.Err() != nil {
		writeCtx, cancel := d.writeContext(ctx)
		defer cancel()
		d.reportError(d.store.RescheduleDeferred(writeCtx, delivery.ID, d.workerID, "worker shutting down", d.clock.Now().UTC()))
		return
	}
	if delivery.LockedUntil != nil && !delivery.LockedUntil.After(d.clock.Now().UTC()) {
		return
	}

	statusCode, respBody, errMsg, durationMs, succeeded := d.executeAttempt(ctx, ep, delivery, now)

	writeCtx, cancel := d.writeContext(ctx)
	defer cancel()

	if !succeeded && ctx.Err() != nil {
		d.reportError(d.store.RescheduleDeferred(writeCtx, delivery.ID, d.workerID, "worker shutting down", d.clock.Now().UTC()))
		return
	}
	leaseExpired := delivery.LockedUntil != nil && !delivery.LockedUntil.After(d.clock.Now().UTC())
	if leaseExpired && !succeeded {
		return
	}

	maxAttemptRespBytes := maxStoredTextBytes
	if d.maxResponseBytes > 0 && d.maxResponseBytes < int64(maxAttemptRespBytes) {
		maxAttemptRespBytes = int(d.maxResponseBytes)
	}

	attempt := core.DeliveryAttempt{
		ID:            core.GenerateID(d.clock.Now()),
		DeliveryID:    delivery.ID,
		EndpointID:    ep.ID,
		AttemptNumber: delivery.Attempts,
		StatusCode:    statusCode,
		ResponseBody:  core.SanitizeUTF8(respBody, maxAttemptRespBytes),
		ErrorMessage:  core.SanitizeUTF8(errMsg, maxStoredTextBytes),
		DurationMs:    durationMs,
		CreatedAt:     d.clock.Now().UTC(),
	}
	d.reportError(d.store.RecordAttempt(writeCtx, attempt))

	if succeeded {
		doneAt := d.clock.Now().UTC()
		markErr := d.store.MarkDelivered(writeCtx, delivery.ID, d.workerID, doneAt)
		d.reportError(markErr)
		stillLeased := delivery.LockedUntil == nil || delivery.LockedUntil.After(doneAt)
		if markErr == nil && stillLeased {
			if isHalfOpenProbe {
				if doneAt.Before(probeLeaseUntil) {
					d.reportError(d.store.RecordEndpointSuccess(writeCtx, ep.ID, doneAt))
				}
			} else if ep.ConsecutiveFailures > 0 || ep.CircuitState != core.CircuitClosed {
				d.reportError(d.store.RecordEndpointSuccess(writeCtx, ep.ID, doneAt))
			}
		}
		return
	}

	failAt := d.clock.Now().UTC()
	policy := core.FailurePolicy{
		FailureThreshold:     d.circuitFailureThreshold,
		Cooldown:             d.circuitCooldown,
		AutoDisableThreshold: d.autoDisableThreshold,
		DisableReason:        "consecutive failures threshold exceeded",
	}
	_, failErr := d.store.RecordEndpointFailure(writeCtx, ep.ID, policy, failAt)
	d.reportError(failErr)

	safeErr := core.SanitizeUTF8(errMsg, maxStoredTextBytes)
	if delivery.Attempts >= delivery.MaxAttempts {
		d.reportError(d.store.MarkDead(writeCtx, delivery.ID, d.workerID, safeErr))
		return
	}

	nextAt := failAt.Add(d.backoffWithJitter(delivery.Attempts))
	d.reportError(d.store.MarkRetry(writeCtx, delivery.ID, d.workerID, safeErr, nextAt))
}

func (d *Dispatcher) executeAttempt(ctx context.Context, ep core.Endpoint, delivery core.Delivery, now time.Time) (statusCode int, respBody, errMsg string, durationMs int64, succeeded bool) {
	ssrfOpts := []SSRFOption{
		WithAllowHTTP(d.allowHTTP),
		WithAllowLoopbackForTesting(d.allowLoopback),
	}
	if len(d.extraBlocked) > 0 {
		ssrfOpts = append(ssrfOpts, WithBlockedCIDRs(d.extraBlocked...))
	}
	if err := ValidateTargetURL(ep.URL, ssrfOpts...); err != nil {
		return 0, "", err.Error(), 0, false
	}

	secrets := ActiveSecretsForEndpoint(ep, now)
	sigHeaders, err := SignStandardWebhooks(delivery.ID, now, delivery.Payload, secrets...)
	if err != nil {
		return 0, "", err.Error(), 0, false
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep.URL, bytes.NewReader(delivery.Payload))
	if err != nil {
		return 0, "", err.Error(), 0, false
	}

	for k, v := range delivery.Headers {
		req.Header.Set(k, v)
	}
	if req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, vals := range sigHeaders {
		if len(vals) > 0 {
			req.Header.Set(k, vals[0])
		}
	}

	start := time.Now()
	resp, err := d.httpClient.Do(req)
	durationMs = time.Since(start).Milliseconds()

	if resp != nil {
		statusCode = resp.StatusCode
		defer func() {
			_ = resp.Body.Close()
		}()
	}

	if err != nil {
		return statusCode, "", err.Error(), durationMs, false
	}

	bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, d.maxResponseBytes))
	respBody = string(bodyBytes)

	if statusCode >= 300 && statusCode < 400 {
		return statusCode, respBody, ErrRedirectBlocked.Error(), durationMs, false
	}
	if statusCode < 200 || statusCode >= 300 {
		return statusCode, respBody, fmt.Sprintf("unexpected HTTP status %d", statusCode), durationMs, false
	}
	if readErr != nil {
		return statusCode, respBody, readErr.Error(), durationMs, false
	}
	return statusCode, respBody, "", durationMs, true
}

func (d *Dispatcher) backoffWithJitter(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	delay := d.baseBackoff
	for i := 1; i < attempt; i++ {
		if delay >= d.maxBackoff/2 {
			delay = d.maxBackoff
			break
		}
		delay *= 2
	}
	if delay > d.maxBackoff {
		delay = d.maxBackoff
	}
	if d.jitterFraction <= 0 {
		return delay
	}

	jitterFactor := 1.0 + (rand.Float64()*2.0-1.0)*d.jitterFraction
	jittered := time.Duration(float64(delay) * jitterFactor)
	if jittered < 0 {
		return 0
	}
	if jittered > d.maxBackoff {
		return d.maxBackoff
	}
	return jittered
}
