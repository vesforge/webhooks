package core_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/vesforge/webhooks/core"
	"github.com/vesforge/webhooks/migrations"
)

type stubDBTX struct{}

func (stubDBTX) ExecContext(_ context.Context, _ string, _ ...any) (sql.Result, error) {
	return nil, nil
}

func (stubDBTX) QueryContext(_ context.Context, _ string, _ ...any) (*sql.Rows, error) {
	return nil, nil
}

func (stubDBTX) QueryRowContext(_ context.Context, _ string, _ ...any) *sql.Row {
	return nil
}

func TestValidateSQLIdentifierAndTxContext(t *testing.T) {
	valid := []string{"", "webhooks", "tenant_1", "_internal", "A1_b2"}
	for _, name := range valid {
		if err := core.ValidateSQLIdentifier(name); err != nil {
			t.Fatalf("ValidateSQLIdentifier(%q) unexpected error: %v", name, err)
		}
	}

	invalid := []string{"1bad", "bad-name", "bad.name", "bad;drop", "space name", strings.Repeat("a", core.MaxSchemaLength+1)}
	for _, name := range invalid {
		err := core.ValidateSQLIdentifier(name)
		if !errors.Is(err, core.ErrInvalidIdentifier) {
			t.Fatalf("ValidateSQLIdentifier(%q) = %v, want ErrInvalidIdentifier", name, err)
		}
	}
	if err := core.ValidateTablePrefix(strings.Repeat("p", core.MaxTablePrefixLength)); err != nil {
		t.Fatalf("ValidateTablePrefix(max) unexpected error: %v", err)
	}
	if err := core.ValidateTablePrefix(strings.Repeat("p", core.MaxTablePrefixLength+1)); !errors.Is(err, core.ErrInvalidIdentifier) {
		t.Fatalf("ValidateTablePrefix(max+1) = %v, want ErrInvalidIdentifier", err)
	}

	ctx := context.Background()
	if got, ok := core.TxFromContext(ctx); ok || got != nil {
		t.Fatalf("expected empty tx context, got (%v, %v)", got, ok)
	}

	var nilCtx context.Context
	if got, ok := core.TxFromContext(nilCtx); ok || got != nil {
		t.Fatalf("expected nil context to return no tx, got (%v, %v)", got, ok)
	}

	txCtxNil := core.WithTx(ctx, nil)
	if got, ok := core.TxFromContext(txCtxNil); ok || got != nil {
		t.Fatalf("expected nil tx to be ignored, got (%v, %v)", got, ok)
	}

	var typedNilDB *sql.DB
	if got, ok := core.TxFromContext(core.WithTx(ctx, typedNilDB)); ok || got != nil {
		t.Fatalf("expected typed-nil *sql.DB rejected, got (%v, %v)", got, ok)
	}

	var typedNilTx *sql.Tx
	if got, ok := core.TxFromContext(core.WithTx(ctx, typedNilTx)); ok || got != nil {
		t.Fatalf("expected typed-nil *sql.Tx rejected, got (%v, %v)", got, ok)
	}

	tx := stubDBTX{}
	txCtx := core.WithTx(ctx, tx)
	got, ok := core.TxFromContext(txCtx)
	if !ok || got == nil {
		t.Fatalf("expected stub tx from context, got (%v, %v)", got, ok)
	}
	if cleared, ok := core.TxFromContext(core.WithTx(txCtx, typedNilDB)); ok || cleared != nil {
		t.Fatalf("expected typed-nil *sql.DB to clear outer tx, got (%v, %v)", cleared, ok)
	}
	if cleared, ok := core.TxFromContext(core.WithTx(txCtx, typedNilTx)); ok || cleared != nil {
		t.Fatalf("expected typed-nil *sql.Tx to clear outer tx, got (%v, %v)", cleared, ok)
	}
}

func TestGenerateIDAndSanitizeUTF8(t *testing.T) {
	t1 := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(10 * time.Millisecond)

	id1 := core.GenerateID(t1)
	id2 := core.GenerateID(t2)
	idZero := core.GenerateID(time.Time{})

	for _, id := range []string{id1, id2, idZero} {
		if len(id) != 32 {
			t.Fatalf("GenerateID len = %d, want 32 (%q)", len(id), id)
		}
		if id[12] != '7' {
			t.Fatalf("GenerateID version nibble = %c, want '7' (%q)", id[12], id)
		}
		variant := id[16]
		if variant != '8' && variant != '9' && variant != 'a' && variant != 'b' {
			t.Fatalf("GenerateID variant nibble = %c, want 8/9/a/b (%q)", variant, id)
		}
	}
	if id1 >= id2 {
		t.Fatalf("expected time-ordered IDs: %q < %q", id1, id2)
	}

	if got := core.SanitizeUTF8("hello", 0); got != "" {
		t.Fatalf("SanitizeUTF8 maxBytes=0 = %q, want empty", got)
	}
	if got := core.SanitizeUTF8("", 10); got != "" {
		t.Fatalf("SanitizeUTF8 empty = %q, want empty", got)
	}

	invalidBytes := string([]byte{'o', 'k', 0xff, 0xfe, 0x00, '!'})
	sanitized := core.SanitizeUTF8(invalidBytes, 64)
	if !utf8.ValidString(sanitized) {
		t.Fatalf("expected valid UTF-8, got %q", sanitized)
	}
	if strings.ContainsRune(sanitized, 0) {
		t.Fatalf("expected NUL bytes to be removed, got %q", sanitized)
	}

	// "a" (1 byte) + "€" (3 bytes) + "b" (1 byte) = 5 bytes; maxBytes=3 must cut to "a".
	truncated := core.SanitizeUTF8("a€b", 3)
	if truncated != "a" {
		t.Fatalf("SanitizeUTF8 rune truncation = %q, want %q", truncated, "a")
	}
	if !utf8.ValidString(truncated) {
		t.Fatalf("truncated string is not valid UTF-8: %q", truncated)
	}

	// Multi-byte rune larger than maxBytes=2 yields empty string.
	if got := core.SanitizeUTF8("€", 2); got != "" {
		t.Fatalf("SanitizeUTF8(€ , 2) = %q, want empty", got)
	}
}

func TestMemoryStoreEndpointLifecycleAndDeepClone(t *testing.T) {
	ctx := context.Background()
	store := core.NewMemoryStore()
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

	if err := store.CreateEndpoint(ctx, core.Endpoint{URL: "https://example.com/wh"}); !errors.Is(err, core.ErrEmptyEndpointID) {
		t.Fatalf("expected ErrEmptyEndpointID, got %v", err)
	}
	if err := store.CreateEndpoint(ctx, core.Endpoint{ID: "ep-1"}); !errors.Is(err, core.ErrEmptyURL) {
		t.Fatalf("expected ErrEmptyURL, got %v", err)
	}

	evTypes := []string{"order.paid"}
	meta := map[string]string{"env": "prod"}
	exp := now.Add(time.Hour)
	ep1 := core.Endpoint{
		ID:                      "ep-b",
		URL:                     "https://example.com/b",
		Secret:                  "whsec_abc",
		PreviousSecret:          "whsec_old",
		PreviousSecretExpiresAt: &exp,
		EventTypes:              evTypes,
		Metadata:                meta,
		CreatedAt:               now,
		UpdatedAt:               now,
	}
	if err := store.CreateEndpoint(ctx, ep1); err != nil {
		t.Fatalf("CreateEndpoint(ep-b) error: %v", err)
	}
	if err := store.CreateEndpoint(ctx, ep1); !errors.Is(err, core.ErrEndpointAlreadyExists) {
		t.Fatalf("expected ErrEndpointAlreadyExists, got %v", err)
	}

	// Mutate caller inputs after insert to verify deep cloning.
	evTypes[0] = "mutated"
	meta["env"] = "mutated"
	exp = exp.Add(24 * time.Hour)

	got, err := store.GetEndpoint(ctx, "ep-b")
	if err != nil {
		t.Fatalf("GetEndpoint error: %v", err)
	}
	if got.EventTypes[0] != "order.paid" || got.Metadata["env"] != "prod" {
		t.Fatalf("endpoint inputs were not deep-cloned: %+v", got)
	}
	if got.PreviousSecretExpiresAt == nil || !got.PreviousSecretExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("PreviousSecretExpiresAt was mutated: %v", got.PreviousSecretExpiresAt)
	}
	// Mutate returned copy and verify store remains untouched.
	got.EventTypes[0] = "changed"
	got.Metadata["env"] = "changed"
	got2, _ := store.GetEndpoint(ctx, "ep-b")
	if got2.EventTypes[0] != "order.paid" || got2.Metadata["env"] != "prod" {
		t.Fatalf("GetEndpoint did not deep-clone on read: %+v", got2)
	}

	// Create wildcard endpoint ep-a and disabled endpoint ep-c.
	if err := store.CreateEndpoint(ctx, core.Endpoint{
		ID:        "ep-a",
		URL:       "https://example.com/a",
		Secret:    "s1",
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreateEndpoint(ep-a) error: %v", err)
	}
	if err := store.CreateEndpoint(ctx, core.Endpoint{
		ID:        "ep-c",
		URL:       "https://example.com/c",
		Secret:    "s2",
		Status:    core.EndpointDisabled,
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreateEndpoint(ep-c) error: %v", err)
	}

	matched, err := store.ListEndpointsForEvent(ctx, "order.paid")
	if err != nil {
		t.Fatalf("ListEndpointsForEvent error: %v", err)
	}
	if len(matched) != 2 || matched[0].ID != "ep-a" || matched[1].ID != "ep-b" {
		t.Fatalf("ListEndpointsForEvent(order.paid) = %+v, want [ep-a, ep-b]", matched)
	}

	filtered, err := store.ListEndpoints(ctx, core.EndpointFilter{Status: core.EndpointDisabled})
	if err != nil {
		t.Fatalf("ListEndpoints error: %v", err)
	}
	if len(filtered) != 1 || filtered[0].ID != "ep-c" {
		t.Fatalf("ListEndpoints(disabled) = %+v, want [ep-c]", filtered)
	}

	// UpdateEndpoint, RotateEndpointSecret, DeleteEndpoint.
	if err := store.UpdateEndpoint(ctx, core.Endpoint{
		ID:         "ep-b",
		URL:        "https://example.com/b-updated",
		EventTypes: []string{"invoice.paid"},
		Metadata:   map[string]string{"env": "staging"},
		UpdatedAt:  now.Add(time.Minute),
	}); err != nil {
		t.Fatalf("UpdateEndpoint error: %v", err)
	}
	rotated, err := store.RotateEndpointSecret(ctx, "ep-b", "whsec_new", now.Add(2*time.Hour), now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("RotateEndpointSecret error: %v", err)
	}
	if rotated.Secret != "whsec_new" || rotated.PreviousSecret != "whsec_abc" || rotated.PreviousSecretExpiresAt == nil {
		t.Fatalf("unexpected rotated endpoint: %+v", rotated)
	}
	if err := store.DeleteEndpoint(ctx, "ep-c"); err != nil {
		t.Fatalf("DeleteEndpoint error: %v", err)
	}
	if _, err := store.GetEndpoint(ctx, "ep-c"); !errors.Is(err, core.ErrEndpointNotFound) {
		t.Fatalf("expected ErrEndpointNotFound after delete, got %v", err)
	}
}

func TestEndpointSecretRedaction(t *testing.T) {
	ep := core.Endpoint{
		ID:             "ep-secret",
		URL:            "https://example.com/hook",
		Secret:         "super-secret-value",
		PreviousSecret: "old-secret-value",
		Status:         core.EndpointActive,
		CircuitState:   core.CircuitClosed,
	}

	raw, err := json.Marshal(ep)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	jsonStr := string(raw)
	if strings.Contains(jsonStr, "super-secret-value") || strings.Contains(jsonStr, "old-secret-value") {
		t.Fatalf("JSON marshaling leaked endpoint secrets: %s", jsonStr)
	}

	var logBuf strings.Builder
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	logger.Info("endpoint loaded", slog.Any("endpoint", ep))
	logStr := logBuf.String()
	if strings.Contains(logStr, "super-secret-value") || strings.Contains(logStr, "old-secret-value") {
		t.Fatalf("slog output leaked endpoint secrets: %s", logStr)
	}
	if !strings.Contains(logStr, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in slog output, got: %s", logStr)
	}
}

func TestMemoryStoreCircuitBreakerAndAutoDisable(t *testing.T) {
	ctx := context.Background()
	store := core.NewMemoryStore()
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

	if err := store.CreateEndpoint(ctx, core.Endpoint{
		ID:        "ep-cb",
		URL:       "https://example.com/cb",
		Secret:    "s",
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreateEndpoint error: %v", err)
	}

	cooldown := time.Minute
	policy := core.FailurePolicy{
		FailureThreshold:     2,
		Cooldown:             cooldown,
		AutoDisableThreshold: 4,
		DisableReason:        "too many failures",
	}
	ep, err := store.RecordEndpointFailure(ctx, "ep-cb", policy, now)
	if err != nil {
		t.Fatalf("RecordEndpointFailure(1) error: %v", err)
	}
	if ep.ConsecutiveFailures != 1 || ep.CircuitState != core.CircuitClosed {
		t.Fatalf("unexpected state after 1st failure: %+v", ep)
	}

	ep, err = store.RecordEndpointFailure(ctx, "ep-cb", policy, now.Add(time.Second))
	if err != nil {
		t.Fatalf("RecordEndpointFailure(2) error: %v", err)
	}
	if ep.ConsecutiveFailures != 2 || ep.CircuitState != core.CircuitOpen || ep.CircuitOpenUntil == nil {
		t.Fatalf("expected open circuit after 2nd failure: %+v", ep)
	}

	// Probe before cooldown fails.
	acquired, err := store.TryAcquireHalfOpenProbe(ctx, "ep-cb", now.Add(30*time.Second), 30*time.Second)
	if err != nil || acquired {
		t.Fatalf("expected probe before cooldown to fail, got (%v, %v)", acquired, err)
	}

	// Concurrent probes after cooldown: exactly 1 succeeds.
	probeAt := now.Add(2 * time.Minute)
	var winners atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, probeErr := store.TryAcquireHalfOpenProbe(ctx, "ep-cb", probeAt, 30*time.Second)
			if probeErr != nil {
				t.Errorf("TryAcquireHalfOpenProbe error: %v", probeErr)
				return
			}
			if ok {
				winners.Add(1)
			}
		}()
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatalf("expected exactly 1 half-open probe winner, got %d", winners.Load())
	}

	// Success resets failures and closes circuit.
	if err := store.RecordEndpointSuccess(ctx, "ep-cb", probeAt.Add(time.Second)); err != nil {
		t.Fatalf("RecordEndpointSuccess error: %v", err)
	}
	ep, _ = store.GetEndpoint(ctx, "ep-cb")
	if ep.ConsecutiveFailures != 0 || ep.CircuitState != core.CircuitClosed || ep.CircuitOpenUntil != nil {
		t.Fatalf("expected closed circuit after success: %+v", ep)
	}

	// Auto-disable threshold reached after 2 failures with threshold=2.
	disablePolicy := core.FailurePolicy{
		FailureThreshold:     1,
		Cooldown:             cooldown,
		AutoDisableThreshold: 2,
		DisableReason:        "auto-disabled",
	}
	ep, err = store.RecordEndpointFailure(ctx, "ep-cb", disablePolicy, probeAt.Add(2*time.Second))
	if err != nil {
		t.Fatalf("RecordEndpointFailure error: %v", err)
	}
	if ep.Status != core.EndpointActive {
		t.Fatalf("expected active after 1 failure, got %s", ep.Status)
	}
	ep, err = store.RecordEndpointFailure(ctx, "ep-cb", disablePolicy, probeAt.Add(3*time.Second))
	if err != nil {
		t.Fatalf("RecordEndpointFailure error: %v", err)
	}
	if ep.Status != core.EndpointDisabled || ep.DisabledReason != "auto-disabled" || ep.DisabledAt == nil {
		t.Fatalf("expected auto-disabled endpoint, got %+v", ep)
	}

	if err := store.EnableEndpoint(ctx, "ep-cb", probeAt.Add(4*time.Second)); err != nil {
		t.Fatalf("EnableEndpoint error: %v", err)
	}
	ep, _ = store.GetEndpoint(ctx, "ep-cb")
	if ep.Status != core.EndpointActive || ep.ConsecutiveFailures != 0 || ep.CircuitState != core.CircuitClosed {
		t.Fatalf("expected clean active state after EnableEndpoint: %+v", ep)
	}

	if err := store.DisableEndpoint(ctx, "ep-cb", "manual", probeAt.Add(5*time.Second)); err != nil {
		t.Fatalf("DisableEndpoint error: %v", err)
	}
	ep, _ = store.GetEndpoint(ctx, "ep-cb")
	if ep.Status != core.EndpointDisabled || ep.DisabledReason != "manual" {
		t.Fatalf("expected disabled state after DisableEndpoint: %+v", ep)
	}
}

func TestMemoryStoreHalfOpenProbeLeaseReclaim(t *testing.T) {
	ctx := context.Background()
	store := core.NewMemoryStore()
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

	if err := store.CreateEndpoint(ctx, core.Endpoint{
		ID:        "ep-probe",
		URL:       "https://example.com/probe",
		Secret:    "s",
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreateEndpoint error: %v", err)
	}

	if _, err := store.RecordEndpointFailure(ctx, "ep-probe", core.FailurePolicy{FailureThreshold: 1, Cooldown: time.Second}, now); err != nil {
		t.Fatalf("RecordEndpointFailure error: %v", err)
	}

	probeAt := now.Add(time.Second)
	acquired, err := store.TryAcquireHalfOpenProbe(ctx, "ep-probe", probeAt, 30*time.Second)
	if err != nil || !acquired {
		t.Fatalf("expected initial half-open probe acquisition, got (%v, %v)", acquired, err)
	}

	// While probeLease is active (probeAt + 29s == now + 30s), a second probe must be rejected.
	acquired, err = store.TryAcquireHalfOpenProbe(ctx, "ep-probe", now.Add(30*time.Second), 30*time.Second)
	if err != nil || acquired {
		t.Fatalf("expected active half-open probe to reject second worker, got (%v, %v)", acquired, err)
	}

	// Once probeLease expires (probeAt + 30s == now + 31s), another worker can reclaim the probe.
	acquired, err = store.TryAcquireHalfOpenProbe(ctx, "ep-probe", now.Add(31*time.Second), 30*time.Second)
	if err != nil || !acquired {
		t.Fatalf("expected expired half-open probe lease to be reclaimed, got (%v, %v)", acquired, err)
	}
}

func TestMemoryStoreDeliveryLifecycleReplayAndPrune(t *testing.T) {
	ctx := context.Background()
	store := core.NewMemoryStore()
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

	payload := []byte(`{"id":"1"}`)
	headers := map[string]string{"X-Custom": "v1"}
	d1 := core.Delivery{
		ID:          "del-1",
		EndpointID:  "ep-1",
		EventType:   "order.paid",
		Payload:     payload,
		Headers:     headers,
		MaxAttempts: 3,
		AvailableAt: now,
		CreatedAt:   now,
	}
	d2 := core.Delivery{
		ID:          "del-2",
		EndpointID:  "ep-1",
		EventType:   "order.paid",
		Payload:     []byte(`{"id":"2"}`),
		MaxAttempts: 2,
		AvailableAt: now.Add(time.Second),
		CreatedAt:   now,
	}
	if err := store.InsertDeliveries(ctx, []core.Delivery{d2, d1}); err != nil {
		t.Fatalf("InsertDeliveries error: %v", err)
	}
	// Mutate caller payload/headers after insert.
	payload[0] = 'X'
	headers["X-Custom"] = "mutated"

	claimed, err := store.ClaimBatch(ctx, "worker-1", 1, 30*time.Second, now.Add(2*time.Second))
	if err != nil {
		t.Fatalf("ClaimBatch error: %v", err)
	}
	if len(claimed) != 1 || claimed[0].ID != "del-1" || claimed[0].Attempts != 1 {
		t.Fatalf("expected del-1 claimed first, got %+v", claimed)
	}
	if string(claimed[0].Payload) != `{"id":"1"}` || claimed[0].Headers["X-Custom"] != "v1" {
		t.Fatalf("delivery payload/headers not deep-cloned: %+v", claimed[0])
	}

	// RescheduleDeferred releases lease and refunds attempt.
	if err := store.RescheduleDeferred(ctx, "del-1", "worker-1", "circuit open", now.Add(3*time.Second)); err != nil {
		t.Fatalf("RescheduleDeferred error: %v", err)
	}
	gotD1, _ := store.GetDelivery(ctx, "del-1")
	if gotD1.Status != core.DeliveryPending || gotD1.Attempts != 0 || gotD1.LockedBy != "" {
		t.Fatalf("unexpected delivery state after RescheduleDeferred: %+v", gotD1)
	}

	// Claim both deliveries, mark del-1 delivered with an attempt record, and del-2 dead.
	claimed, err = store.ClaimBatch(ctx, "worker-1", 10, 30*time.Second, now.Add(5*time.Second))
	if err != nil || len(claimed) != 2 {
		t.Fatalf("expected 2 deliveries claimed, got %d (err=%v)", len(claimed), err)
	}
	if err := store.RecordAttempt(ctx, core.DeliveryAttempt{
		DeliveryID:    "del-1",
		EndpointID:    "ep-1",
		AttemptNumber: 2,
		StatusCode:    200,
		CreatedAt:     now.Add(6 * time.Second),
	}); err != nil {
		t.Fatalf("RecordAttempt(2) error: %v", err)
	}
	if err := store.RecordAttempt(ctx, core.DeliveryAttempt{
		DeliveryID:    "del-1",
		EndpointID:    "ep-1",
		AttemptNumber: 1,
		StatusCode:    500,
		CreatedAt:     now.Add(5 * time.Second),
	}); err != nil {
		t.Fatalf("RecordAttempt(1) error: %v", err)
	}
	// Post-replay attempt with lower AttemptNumber=1 but later CreatedAt MUST sort last.
	if err := store.RecordAttempt(ctx, core.DeliveryAttempt{
		DeliveryID:    "del-1",
		EndpointID:    "ep-1",
		AttemptNumber: 1,
		StatusCode:    201,
		CreatedAt:     now.Add(7 * time.Second),
	}); err != nil {
		t.Fatalf("RecordAttempt(replay-1) error: %v", err)
	}
	attempts, err := store.ListAttempts(ctx, "del-1")
	if err != nil || len(attempts) != 3 || attempts[0].StatusCode != 500 || attempts[1].StatusCode != 200 || attempts[2].StatusCode != 201 {
		t.Fatalf("unexpected chronologically ordered attempts: %+v (err=%v)", attempts, err)
	}

	if err := store.MarkDelivered(ctx, "del-1", "worker-1", now.Add(6*time.Second)); err != nil {
		t.Fatalf("MarkDelivered error: %v", err)
	}
	if err := store.MarkRetry(ctx, "del-2", "worker-1", "500", now.Add(7*time.Second)); err != nil {
		t.Fatalf("MarkRetry error: %v", err)
	}
	// Empty workerID is rejected.
	if err := store.MarkDelivered(ctx, "del-2", "", now); !errors.Is(err, core.ErrEmptyWorkerID) {
		t.Fatalf("expected ErrEmptyWorkerID, got %v", err)
	}
	// Replay on non-dead del-2 must return ErrDeliveryNotFound.
	if err := store.Replay(ctx, "del-2", now.Add(8*time.Second)); !errors.Is(err, core.ErrDeliveryNotFound) {
		t.Fatalf("expected ErrDeliveryNotFound on pending Replay, got %v", err)
	}

	// Reclaim del-2, mark dead, then replay via ReplayDeadByEndpoint and Replay.
	claimed, _ = store.ClaimBatch(ctx, "worker-2", 5, 30*time.Second, now.Add(8*time.Second))
	if len(claimed) != 1 || claimed[0].ID != "del-2" {
		t.Fatalf("expected del-2 reclaimed, got %+v", claimed)
	}
	if err := store.MarkDead(ctx, "del-2", "worker-2", "exhausted"); err != nil {
		t.Fatalf("MarkDead error: %v", err)
	}
	replayed, err := store.ReplayDeadByEndpoint(ctx, "ep-1", 10, now.Add(9*time.Second))
	if err != nil || replayed != 1 {
		t.Fatalf("ReplayDeadByEndpoint = (%d, %v), want (1, nil)", replayed, err)
	}
	gotD2, _ := store.GetDelivery(ctx, "del-2")
	if gotD2.Status != core.DeliveryPending || gotD2.Attempts != 0 {
		t.Fatalf("expected pending attempts=0 after replay, got %+v", gotD2)
	}

	// PruneDeliveries deletes delivered del-1 and its attempts, leaving pending del-2.
	pruned, err := store.PruneDeliveries(ctx, now.Add(10*time.Second), 100)
	if err != nil || pruned != 1 {
		t.Fatalf("PruneDeliveries = (%d, %v), want (1, nil)", pruned, err)
	}
	if _, err := store.GetDelivery(ctx, "del-1"); !errors.Is(err, core.ErrDeliveryNotFound) {
		t.Fatalf("expected del-1 to be pruned, got %v", err)
	}
	if attemptsAfter, _ := store.ListAttempts(ctx, "del-1"); len(attemptsAfter) != 0 {
		t.Fatalf("expected del-1 attempts to be pruned, got %d", len(attemptsAfter))
	}
	remaining, err := store.ListDeliveries(ctx, core.DeliveryFilter{EndpointID: "ep-1"})
	if err != nil || len(remaining) != 1 {
		t.Fatalf("expected del-2 to remain after pruning del-1, got %v (err=%v)", remaining, err)
	}
}

func TestMemoryStoreInboundDedupTTLAndConcurrency(t *testing.T) {
	ctx := context.Background()
	store := core.NewMemoryStore()
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

	ok, err := store.RecordIfAbsent(ctx, "stripe", "evt_1", now, now.Add(time.Minute))
	if err != nil || !ok {
		t.Fatalf("first RecordIfAbsent = (%v, %v), want (true, nil)", ok, err)
	}
	ok, err = store.RecordIfAbsent(ctx, "stripe", "evt_1", now.Add(30*time.Second), now.Add(90*time.Second))
	if err != nil || ok {
		t.Fatalf("duplicate before TTL = (%v, %v), want (false, nil)", ok, err)
	}
	// At exact expiration boundary (expiresAt <= receivedAt), marker is reclaimed.
	ok, err = store.RecordIfAbsent(ctx, "stripe", "evt_1", now.Add(time.Minute), now.Add(2*time.Minute))
	if err != nil || !ok {
		t.Fatalf("reclaim after TTL = (%v, %v), want (true, nil)", ok, err)
	}

	var won atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			inserted, recErr := store.RecordIfAbsent(ctx, "github", "evt_race", now, now.Add(time.Hour))
			if recErr != nil {
				t.Errorf("RecordIfAbsent error: %v", recErr)
				return
			}
			if inserted {
				won.Add(1)
			}
		}()
	}
	wg.Wait()
	if won.Load() != 1 {
		t.Fatalf("expected 1 concurrent winner, got %d", won.Load())
	}

	pruned, err := store.PruneInbound(ctx, now.Add(3*time.Minute), 10)
	if err != nil || pruned != 1 {
		t.Fatalf("PruneInbound = (%d, %v), want (1, nil)", pruned, err)
	}
}

func TestEmbeddedMigrationsContainSchema(t *testing.T) {
	pgSQL, err := fs.ReadFile(migrations.PostgresFS, "postgres/0001_init.sql")
	if err != nil {
		t.Fatalf("read postgres 0001_init.sql: %v", err)
	}
	if !strings.Contains(string(pgSQL), "idx_webhook_deliveries_delivered") {
		t.Fatalf("postgres migration missing idx_webhook_deliveries_delivered")
	}

	mySQL, err := fs.ReadFile(migrations.MySQLFS, "mysql/0001_init.sql")
	if err != nil {
		t.Fatalf("read mysql 0001_init.sql: %v", err)
	}
	if !strings.Contains(string(mySQL), "idx_webhook_deliveries_delivered") {
		t.Fatalf("mysql migration missing idx_webhook_deliveries_delivered")
	}
}
