package webhooks

import (
	"context"
	"errors"
	"flag"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/console"

	"github.com/vesforge/webhooks/core"
	"github.com/vesforge/webhooks/outbound"
)

const (
	defaultPruneAfter  = 7 * 24 * time.Hour
	defaultPruneLimit  = 1000
	defaultReplayLimit = 100
)

var (
	_ laravel.Command = (*dispatchCommand)(nil)
	_ laravel.Command = (*replayCommand)(nil)
	_ laravel.Command = (*pruneCommand)(nil)
)

type dispatchCommand struct {
	cfg           Config
	storeOverride core.Store
	extraOpts     []outbound.DispatcherOption
}

func (*dispatchCommand) Name() string { return "webhooks:dispatch" }

func (*dispatchCommand) Description() string {
	return "Dispatch pending outbound webhook deliveries"
}

func (*dispatchCommand) LongRunning() bool { return true }

func (cmd *dispatchCommand) Run(ctx context.Context, c *console.Console) error {
	store := cmd.storeOverride
	if store == nil {
		var err error
		store, err = StoresFromContext(ctx, cmd.cfg)
		if err != nil {
			return err
		}
	}

	var opts []outbound.DispatcherOption
	if cmd.cfg.WorkerID != "" {
		opts = append(opts, outbound.WithWorkerID(cmd.cfg.WorkerID))
	}
	if cmd.cfg.BatchSize > 0 {
		opts = append(opts, outbound.WithBatchSize(cmd.cfg.BatchSize))
	}
	if cmd.cfg.PollInterval > 0 {
		opts = append(opts, outbound.WithPollInterval(cmd.cfg.PollInterval))
	}
	if cmd.cfg.LeaseDuration > 0 {
		opts = append(opts, outbound.WithLeaseDuration(cmd.cfg.LeaseDuration))
	}
	if cmd.cfg.BaseBackoff > 0 || cmd.cfg.MaxBackoff > 0 {
		opts = append(opts, outbound.WithBackoff(cmd.cfg.BaseBackoff, cmd.cfg.MaxBackoff))
	}
	if cmd.cfg.RequestTimeout > 0 {
		opts = append(opts, outbound.WithRequestTimeout(cmd.cfg.RequestTimeout))
	}
	if cmd.cfg.MaxResponseBytes > 0 {
		opts = append(opts, outbound.WithMaxResponseBytes(cmd.cfg.MaxResponseBytes))
	}
	if cmd.cfg.CircuitFailureThreshold < 0 {
		opts = append(opts, outbound.WithCircuitBreaker(0, cmd.cfg.CircuitCooldown))
	} else if cmd.cfg.CircuitFailureThreshold > 0 {
		opts = append(opts, outbound.WithCircuitBreaker(cmd.cfg.CircuitFailureThreshold, cmd.cfg.CircuitCooldown))
	} else if cmd.cfg.CircuitCooldown > 0 {
		opts = append(opts, outbound.WithCircuitBreaker(5, cmd.cfg.CircuitCooldown))
	}
	if cmd.cfg.AutoDisableThreshold > 0 {
		opts = append(opts, outbound.WithAutoDisableThreshold(cmd.cfg.AutoDisableThreshold))
	}
	if cmd.cfg.AllowHTTP {
		opts = append(opts, outbound.WithAllowHTTP(true))
	}
	if cmd.cfg.AllowLoopbackForTesting {
		opts = append(opts, outbound.WithAllowLoopbackForTesting(true))
	}
	if cmd.cfg.Concurrency > 0 {
		opts = append(opts, outbound.WithConcurrency(cmd.cfg.Concurrency))
	}
	if cmd.cfg.JitterFraction != nil {
		opts = append(opts, outbound.WithJitterFraction(*cmd.cfg.JitterFraction))
	}
	if cmd.cfg.DefaultMaxAttempts > 0 {
		opts = append(opts, outbound.WithDefaultMaxAttempts(cmd.cfg.DefaultMaxAttempts))
	}
	if len(cmd.cfg.BlockedCIDRs) > 0 {
		opts = append(opts, outbound.WithBlockedCIDRs(cmd.cfg.BlockedCIDRs...))
	}
	if cmd.cfg.Logger != nil {
		opts = append(opts, outbound.WithLogger(cmd.cfg.Logger))
	}
	if cmd.cfg.ErrorHandler != nil {
		opts = append(opts, outbound.WithErrorHandler(cmd.cfg.ErrorHandler))
	} else if cmd.cfg.Logger == nil {
		var errMu sync.Mutex
		opts = append(opts, outbound.WithErrorHandler(func(err error) {
			errMu.Lock()
			c.Errorf("webhook dispatcher error: %v", err)
			errMu.Unlock()
		}))
	}
	opts = append(opts, cmd.extraOpts...)

	dispatcher, err := outbound.NewDispatcher(store, opts...)
	if err != nil {
		return err
	}

	c.Info("Starting webhook dispatcher...")
	err = dispatcher.Run(ctx)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

type replayCommand struct {
	cfg            Config
	deliveryID     string
	endpointID     string
	limit          int
	enableEndpoint bool
	storeOverride  core.Store
	clock          core.Clock
}

func (*replayCommand) Name() string { return "webhooks:replay" }

func (*replayCommand) Description() string {
	return "Replay dead outbound webhook deliveries"
}

func (cmd *replayCommand) Flags(flags *flag.FlagSet) {
	flags.StringVar(&cmd.deliveryID, "id", "", "Dead delivery ID to replay")
	flags.StringVar(&cmd.endpointID, "endpoint", "", "Replay dead deliveries for this endpoint ID")
	flags.IntVar(&cmd.limit, "limit", defaultReplayLimit, "Maximum dead deliveries to replay when -id is omitted")
	flags.BoolVar(&cmd.enableEndpoint, "enable-endpoint", false, "Enable the target endpoint before replaying dead deliveries")
}

func (cmd *replayCommand) Run(ctx context.Context, c *console.Console) error {
	id := strings.TrimSpace(cmd.deliveryID)
	endpointID := strings.TrimSpace(cmd.endpointID)

	if id != "" && endpointID != "" {
		return errors.New("webhooks:replay: -id and -endpoint are mutually exclusive")
	}
	if cmd.enableEndpoint && id == "" && endpointID == "" {
		return errors.New("webhooks:replay: -enable-endpoint requires either -id or -endpoint")
	}

	store := cmd.storeOverride
	if store == nil {
		var err error
		store, err = StoresFromContext(ctx, cmd.cfg)
		if err != nil {
			return err
		}
	}

	clk := cmd.clock
	if clk == nil {
		clk = core.RealClock{}
	}
	now := clk.Now().UTC()

	if cmd.enableEndpoint && endpointID != "" {
		if err := store.EnableEndpoint(ctx, endpointID, now); err != nil {
			return err
		}
	}

	if id != "" {
		if cmd.enableEndpoint {
			del, err := store.GetDelivery(ctx, id)
			if err != nil {
				return err
			}
			if del.EndpointID != "" && (del.Status == "" || del.Status == core.DeliveryDead) {
				if err := store.EnableEndpoint(ctx, del.EndpointID, now); err != nil {
					return err
				}
			}
		}
		disabledEndpoint := lookupDisabledEndpointForDelivery(ctx, store, id)
		if err := store.Replay(ctx, id, now); err != nil {
			return err
		}
		if disabledEndpoint != "" {
			c.Warnf("Endpoint %s is disabled; replayed delivery %s will be marked dead unless the endpoint is enabled", disabledEndpoint, id)
		}
		c.Successf("Replayed delivery %s", id)
		return nil
	}

	limit := cmd.limit
	if limit <= 0 {
		limit = defaultReplayLimit
	}

	var disabledEndpoints []string
	if endpointID != "" {
		if ep, err := store.GetEndpoint(ctx, endpointID); err == nil && ep.Status == core.EndpointDisabled {
			disabledEndpoints = []string{ep.ID}
		}
	} else {
		disabledEndpoints = findDisabledEndpointsForDeadDeliveries(ctx, store, limit)
	}

	replayed, err := store.ReplayDeadByEndpoint(ctx, endpointID, limit, now)
	if err != nil {
		return err
	}

	if replayed > 0 && len(disabledEndpoints) > 0 {
		c.Warnf("Target endpoint(s) %s disabled; replayed deliveries will be marked dead unless enabled", strings.Join(disabledEndpoints, ", "))
	} else if endpointID != "" && len(disabledEndpoints) > 0 {
		c.Warnf("Endpoint %s is disabled", endpointID)
	}

	c.Successf("Replayed %d dead deliveries", replayed)
	return nil
}

func lookupDisabledEndpointForDelivery(ctx context.Context, store core.Store, deliveryID string) string {
	del, err := store.GetDelivery(ctx, deliveryID)
	if err != nil || del.EndpointID == "" {
		return ""
	}
	ep, err := store.GetEndpoint(ctx, del.EndpointID)
	if err == nil && ep.Status == core.EndpointDisabled {
		return ep.ID
	}
	return ""
}

func findDisabledEndpointsForDeadDeliveries(ctx context.Context, store core.Store, limit int) []string {
	dead, err := store.ListDeliveries(ctx, core.DeliveryFilter{
		Status: core.DeliveryDead,
		Limit:  limit,
	})
	if err != nil {
		return nil
	}

	seen := make(map[string]struct{})
	var disabled []string
	for _, d := range dead {
		if d.EndpointID == "" {
			continue
		}
		if _, exists := seen[d.EndpointID]; exists {
			continue
		}
		seen[d.EndpointID] = struct{}{}
		if ep, err := store.GetEndpoint(ctx, d.EndpointID); err == nil && ep.Status == core.EndpointDisabled {
			disabled = append(disabled, ep.ID)
		}
	}
	sort.Strings(disabled)
	return slices.Compact(disabled)
}

type pruneCommand struct {
	cfg           Config
	limit         int
	olderThan     time.Duration
	olderThanSet  bool
	storeOverride core.Store
	clock         core.Clock
}

func (*pruneCommand) Name() string { return "webhooks:prune" }

func (*pruneCommand) Description() string {
	return "Prune delivered webhook deliveries and expired inbound deduplication records"
}

func (cmd *pruneCommand) Flags(flags *flag.FlagSet) {
	defaultAge := cmd.cfg.PruneAfter
	if defaultAge <= 0 {
		defaultAge = defaultPruneAfter
	}
	cmd.olderThan = defaultAge
	cmd.olderThanSet = false
	flags.IntVar(&cmd.limit, "limit", defaultPruneLimit, "Maximum rows deleted per batch")
	flags.Func("older-than", "Delete delivered deliveries older than this duration (default "+defaultAge.String()+")", func(s string) error {
		d, err := time.ParseDuration(s)
		if err != nil {
			return err
		}
		cmd.olderThan = d
		cmd.olderThanSet = true
		return nil
	})
}

func (cmd *pruneCommand) Run(ctx context.Context, c *console.Console) error {
	olderThan := cmd.olderThan
	if olderThan < 0 {
		return errors.New("webhooks:prune: -older-than must be non-negative")
	}
	if !cmd.olderThanSet && olderThan == 0 {
		olderThan = cmd.cfg.PruneAfter
		if olderThan <= 0 {
			olderThan = defaultPruneAfter
		}
	}

	limit := cmd.limit
	if limit <= 0 {
		limit = defaultPruneLimit
	}

	store := cmd.storeOverride
	if store == nil {
		var err error
		store, err = StoresFromContext(ctx, cmd.cfg)
		if err != nil {
			return err
		}
	}

	clk := cmd.clock
	if clk == nil {
		clk = core.RealClock{}
	}
	now := clk.Now().UTC()
	deliveryCutoff := now.Add(-olderThan)

	var totalDeliveries, totalInbound int64
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		deleted, err := store.PruneDeliveries(ctx, deliveryCutoff, limit)
		if err != nil {
			return err
		}
		totalDeliveries += deleted
		if deleted < int64(limit) {
			break
		}
	}

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		deleted, err := store.PruneInbound(ctx, now, limit)
		if err != nil {
			return err
		}
		totalInbound += deleted
		if deleted < int64(limit) {
			break
		}
	}

	c.Successf("Pruned deliveries=%d inbound=%d", totalDeliveries, totalInbound)
	return nil
}
