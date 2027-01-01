package webhooks

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/web"

	"github.com/vesforge/webhooks/inbound"
	"github.com/vesforge/webhooks/outbound"
)

type failingReleaseDedup struct {
	err error
}

func (failingReleaseDedup) RecordIfAbsent(context.Context, string, string, time.Time, time.Time) (bool, error) {
	return true, nil
}

func (d failingReleaseDedup) Delete(context.Context, string, string) error { return d.err }

func TestNewVerifyWebhookSurfacesConfigErrorsEagerly(t *testing.T) {
	if _, err := NewVerifyWebhook(VerifyWebhook{}); err == nil {
		t.Fatal("expected error for missing secrets")
	}
	if _, err := NewVerifyWebhook(VerifyWebhook{Secrets: []string{"s"}, Scheme: inbound.SchemeHMAC}); err == nil {
		t.Fatal("expected error for HMAC scheme without HMACConfig")
	} else if !strings.Contains(err.Error(), "invalid VerifyWebhook configuration") {
		t.Fatalf("unexpected error: %v", err)
	}

	// Eager dedup and SQL identifier validation even when Deduplicator is nil (store-backed).
	if _, err := NewVerifyWebhook(VerifyWebhook{
		Scheme:      inbound.SchemeHMAC,
		Secrets:     []string{"secret"},
		HMACConfig:  &inbound.HMACConfig{HeaderName: "X-Sig"},
		Deduplicate: true,
	}); err == nil {
		t.Fatal("expected error for HMAC with Deduplicate=true and no IDHeader/IDExtractor")
	}
	if _, err := NewVerifyWebhook(VerifyWebhook{
		Secrets:     []string{"whsec_dGVzdA=="},
		Deduplicate: true,
		DedupSource: strings.Repeat("x", 200),
	}); err == nil {
		t.Fatal("expected error for oversized DedupSource")
	}
	if _, err := NewVerifyWebhook(VerifyWebhook{
		Secrets:     []string{"whsec_dGVzdA=="},
		Deduplicate: true,
		Schema:      "bad;schema",
	}); err == nil {
		t.Fatal("expected error for invalid Schema")
	}
	if _, err := NewVerifyWebhook(VerifyWebhook{
		Secrets:     []string{"whsec_dGVzdA=="},
		Deduplicate: true,
		TablePrefix: "bad-prefix",
	}); err == nil {
		t.Fatal("expected error for invalid TablePrefix")
	}

	mw, err := NewVerifyWebhook(VerifyWebhook{Secrets: []string{"whsec_dGVzdA=="}})
	if err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if mw.Verifier == nil {
		t.Fatal("expected pre-built Verifier for request-independent config")
	}

	lazy, err := NewVerifyWebhook(VerifyWebhook{Secrets: []string{"whsec_dGVzdA=="}, Deduplicate: true})
	if err != nil {
		t.Fatalf("valid dedup config rejected: %v", err)
	}
	if lazy.Verifier != nil {
		t.Fatal("store-backed dedup must stay lazy (needs the request)")
	}

	defer func() {
		if recover() == nil {
			t.Fatal("MustVerifyWebhook must panic on invalid config")
		}
	}()
	MustVerifyWebhook(VerifyWebhook{})
}

func TestNewVerifyWebhookPreservesDeduplicatorAtRuntime(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	clk := fixedClock{now: now}
	secret := "whsec_dGVzdC1zZWNyZXQta2V5LTEyMzQ1Njc4OTA="
	payload := []byte(`{"order":"1"}`)
	hdrs, err := outbound.SignStandardWebhooks("msg_prebuild_dedup", now, payload, secret)
	if err != nil {
		t.Fatalf("SignStandardWebhooks: %v", err)
	}

	dedup := inbound.NewMemoryDeduplicator(inbound.WithMemoryDedupClock(clk))
	mw, err := NewVerifyWebhook(VerifyWebhook{
		Scheme:           inbound.SchemeStandardWebhooks,
		Secrets:          []string{secret},
		Deduplicate:      true,
		Deduplicator:     dedup,
		RejectDuplicates: true,
		Clock:            clk,
	})
	if err != nil {
		t.Fatalf("NewVerifyWebhook: %v", err)
	}
	if mw.Verifier == nil {
		t.Fatal("expected pre-built Verifier when explicit Deduplicator is supplied")
	}

	var calls atomic.Int32
	next := func(*web.Request) *web.Response {
		calls.Add(1)
		return &web.Response{Status: http.StatusCreated}
	}

	req1 := httptest.NewRequest(http.MethodPost, "/hook", bytes.NewReader(payload))
	req1.Header = hdrs.Clone()
	if res := mw.Handle(&web.Request{Request: req1}, next); res.Status != http.StatusCreated {
		t.Fatalf("first request status = %d, want 201", res.Status)
	}

	req2 := httptest.NewRequest(http.MethodPost, "/hook", bytes.NewReader(payload))
	req2.Header = hdrs.Clone()
	if res := mw.Handle(&web.Request{Request: req2}, next); res.Status != http.StatusConflict {
		t.Fatalf("duplicate request status = %d, want 409 (dedup must remain active)", res.Status)
	}
	if calls.Load() != 1 {
		t.Fatalf("downstream called %d times, want 1", calls.Load())
	}
}

func TestVerifyWebhookHandlersNULAndPackageGuards(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	clk := fixedClock{now: now}
	secret := "whsec_dGVzdC1zZWNyZXQta2V5LTEyMzQ1Njc4OTA="
	payload := []byte(`{"ok":true}`)
	hdrs, _ := outbound.SignStandardWebhooks("msg_rel_err", now, payload, secret)

	// ReleaseErrorHandler receives dedup delete errors after 5xx.
	wantRelErr := errors.New("release failed")
	var gotRelErr error
	mwRel := MustVerifyWebhook(VerifyWebhook{
		Secrets:      []string{secret},
		Deduplicator: failingReleaseDedup{err: wantRelErr},
		Clock:        clk,
		ReleaseErrorHandler: func(_ *http.Request, err error) {
			gotRelErr = err
		},
	})
	req := httptest.NewRequest(http.MethodPost, "/hook", bytes.NewReader(payload))
	req.Header = hdrs.Clone()
	res := mwRel.Handle(&web.Request{Request: req}, func(*web.Request) *web.Response {
		return &web.Response{Status: http.StatusInternalServerError}
	})
	if res.Status != http.StatusInternalServerError || !errors.Is(gotRelErr, wantRelErr) {
		t.Fatalf("ReleaseErrorHandler got=%v status=%d, want %v / 500", gotRelErr, res.Status, wantRelErr)
	}

	// ConfigErrorHandler receives lazy configuration/store resolution errors.
	var gotCfgErr error
	mwCfg := VerifyWebhook{
		Secrets:            []string{"!!!not-base64!!!"},
		ConfigErrorHandler: func(err error) { gotCfgErr = err },
	}
	cfgReq := httptest.NewRequest(http.MethodPost, "/hook", bytes.NewReader(payload))
	if res := mwCfg.Handle(&web.Request{Request: cfgReq}, func(*web.Request) *web.Response {
		return &web.Response{Status: http.StatusOK}
	}); res.Status != http.StatusInternalServerError || gotCfgErr == nil {
		t.Fatalf("ConfigErrorHandler got=%v status=%d, want non-nil err / 500", gotCfgErr, res.Status)
	}

	// Stripe JSON ID containing NUL byte maps to HTTP 400 (not 500).
	stripeSecret := "whsec_stripe_nul"
	nulPayload := []byte(`{"id":"evt\u00001"}`)
	ts := now.Unix()
	mac := hmac.New(sha256.New, []byte(stripeSecret))
	mac.Write([]byte(fmt.Sprintf("%d.", ts)))
	mac.Write(nulPayload)
	stripeMW := MustVerifyWebhook(VerifyWebhook{
		Scheme:       inbound.SchemeStripe,
		Secrets:      []string{stripeSecret},
		Deduplicate:  true,
		Deduplicator: inbound.NewMemoryDeduplicator(inbound.WithMemoryDedupClock(clk)),
		Clock:        clk,
	})
	stripeReq := httptest.NewRequest(http.MethodPost, "/stripe", bytes.NewReader(nulPayload))
	stripeReq.Header.Set("Stripe-Signature", fmt.Sprintf("t=%d,v1=%s", ts, hex.EncodeToString(mac.Sum(nil))))
	if res := stripeMW.Handle(&web.Request{Request: stripeReq}, func(*web.Request) *web.Response {
		return &web.Response{Status: http.StatusOK}
	}); res.Status != http.StatusBadRequest {
		t.Fatalf("NUL Stripe event ID status = %d, want 400", res.Status)
	}

	// Nil Package / Registrar guards and ErrSchemaUnsupported on MySQL/MariaDB.
	var nilPkg *Package
	if err := nilPkg.Register(nil); err == nil {
		t.Fatal("expected error for nil Package.Register")
	}
	if _, err := nilPkg.Store(context.Background()); err == nil {
		t.Fatal("expected error for nil Package.Store")
	}
	if _, err := nilPkg.Enqueue(context.Background(), outbound.EnqueueRequest{}); err == nil {
		t.Fatal("expected error for nil Package.Enqueue")
	}
	if err := New(Config{}).Register(nil); err == nil {
		t.Fatal("expected error for Register(nil)")
	}

	myDrv := &fakeLaravelDriver{scheme: "testmyschema", dialect: db.MySQL}
	app, err := laravel.New(laravel.Options{
		Env:     config.NewEnv(nil),
		Drivers: []db.Driver{myDrv},
		Configure: func(cfg *config.Config, _ *config.Env) {
			cfg.Database.URL = "testmyschema://localhost/app"
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	defer func() { _ = app.Close() }()
	appCtx := app.Context(context.Background())
	if _, err := StoresFromContext(appCtx, Config{Schema: "wh"}); !errors.Is(err, ErrSchemaUnsupported) {
		t.Fatalf("StoresFromContext(mysql+schema) = %v, want ErrSchemaUnsupported", err)
	}
	if err := migrateFromContext(appCtx, Config{Schema: "wh"}); !errors.Is(err, ErrSchemaUnsupported) {
		t.Fatalf("migrateFromContext(mysql+schema) = %v, want ErrSchemaUnsupported", err)
	}
}
