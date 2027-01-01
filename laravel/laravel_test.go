package webhooks

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/console"
	"go.laravel.com/db"
	"go.laravel.com/web"

	"github.com/vesforge/webhooks/core"
	"github.com/vesforge/webhooks/inbound"
	"github.com/vesforge/webhooks/outbound"
)

type fixedClock struct {
	now time.Time
}

func (c fixedClock) Now() time.Time {
	return c.now
}

func TestInterfaceCompliance(t *testing.T) {
	var _ laravel.Package = New(Config{})
	var _ laravel.Command = (*dispatchCommand)(nil)
	var _ laravel.Command = (*replayCommand)(nil)
	var _ laravel.Command = (*pruneCommand)(nil)

	dispatchCmd := &dispatchCommand{}
	if !dispatchCmd.LongRunning() {
		t.Fatal("expected webhooks:dispatch LongRunning() to be true")
	}
}

func runCommandWithFlags(t *testing.T, ctx context.Context, cmd laravel.Command, args ...string) (string, string, error) {
	t.Helper()
	if fp, ok := cmd.(interface{ Flags(*flag.FlagSet) }); ok {
		fs := flag.NewFlagSet(cmd.Name(), flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		fp.Flags(fs)
		if err := fs.Parse(args); err != nil {
			return "", "", err
		}
	}
	var stdout, stderr bytes.Buffer
	c := console.New(nil, &stdout, &stderr)
	err := cmd.Run(ctx, c)
	return stdout.String(), stderr.String(), err
}

func TestRegisterAndCommandsViaLaravelApp(t *testing.T) {
	pgDrv := &fakeLaravelDriver{scheme: "testpg", dialect: db.Postgres}
	pkg := New(Config{
		Schema:      "wh",
		TablePrefix: "app",
	})

	app, err := laravel.New(laravel.Options{
		Env:      config.NewEnv(nil),
		Drivers:  []db.Driver{pgDrv},
		Packages: []laravel.Package{pkg},
		Configure: func(cfg *config.Config, _ *config.Env) {
			cfg.Database.URL = "testpg://localhost/app"
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	defer func() { _ = app.Close() }()

	appCtx := app.Context(context.Background())

	var stdout, stderr bytes.Buffer
	c := console.New(nil, &stdout, &stderr)

	if err := app.Call(appCtx, c, "webhooks:prune"); err != nil {
		t.Fatalf("app.Call webhooks:prune: %v", err)
	}
	if !strings.Contains(stderr.String(), "Pruned deliveries=0 inbound=0") {
		t.Fatalf("unexpected webhooks:prune stderr: %q", stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if err := app.Call(appCtx, c, "webhooks:replay", "-endpoint", "ep-1", "-limit", "25"); err != nil {
		t.Fatalf("app.Call webhooks:replay: %v", err)
	}
	if !strings.Contains(stderr.String(), "Replayed 0 dead deliveries") {
		t.Fatalf("unexpected webhooks:replay stderr: %q", stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	dispatchCtx, cancel := context.WithCancel(appCtx)
	cancel()
	if err := app.Call(dispatchCtx, c, "webhooks:dispatch"); err != nil {
		t.Fatalf("app.Call webhooks:dispatch with cancelled ctx: %v", err)
	}
}

func TestVerifyWebhookMiddleware(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	clk := fixedClock{now: now}

	t.Run("valid Standard Webhooks restores body and attaches VerifiedEvent", func(t *testing.T) {
		secret := "whsec_dGVzdC1zZWNyZXQta2V5LTEyMzQ1Njc4OTA="
		payload := []byte(`{"event":"invoice.paid","amount":4200}`)
		hdrs, err := outbound.SignStandardWebhooks("msg_std_1", now, payload, secret)
		if err != nil {
			t.Fatalf("SignStandardWebhooks: %v", err)
		}

		mw := VerifyWebhook{
			Scheme:  inbound.SchemeStandardWebhooks,
			Secrets: []string{secret},
			Clock:   clk,
		}

		req := httptest.NewRequest(http.MethodPost, "/webhooks/standard", bytes.NewReader(payload))
		req.Header = hdrs

		var called bool
		res := mw.Handle(&web.Request{Request: req}, func(r *web.Request) *web.Response {
			called = true
			ev, ok := inbound.VerifiedEventFromContext(r.Context())
			if !ok {
				t.Fatal("expected VerifiedEvent in request context")
			}
			if ev.ID != "msg_std_1" || !bytes.Equal(ev.Body, payload) {
				t.Fatalf("unexpected VerifiedEvent: %+v", ev)
			}
			bodyCopy, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatalf("read restored r.Body: %v", err)
			}
			if !bytes.Equal(bodyCopy, payload) {
				t.Fatalf("restored r.Body = %q, want %q", bodyCopy, payload)
			}
			return &web.Response{Status: http.StatusOK, Body: []byte("ok")}
		})

		if !called || res.Status != http.StatusOK {
			t.Fatalf("expected handler called and 200 OK, got called=%v status=%d", called, res.Status)
		}
	})

	t.Run("valid Stripe signature with literal whsec_ secret", func(t *testing.T) {
		secret := "whsec_stripe_raw_secret"
		payload := []byte(`{"id":"evt_1","type":"charge.succeeded"}`)
		ts := strconv.FormatInt(now.Unix(), 10)
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(ts + "."))
		mac.Write(payload)
		sig := hex.EncodeToString(mac.Sum(nil))

		mw := VerifyWebhook{
			Scheme:  inbound.SchemeStripe,
			Secrets: []string{secret},
			Clock:   clk,
		}

		req := httptest.NewRequest(http.MethodPost, "/webhooks/stripe", bytes.NewReader(payload))
		req.Header.Set("Stripe-Signature", fmt.Sprintf("t=%s,v1=%s", ts, sig))

		var called bool
		res := mw.Handle(&web.Request{Request: req}, func(r *web.Request) *web.Response {
			called = true
			ev, ok := inbound.VerifiedEventFromContext(r.Context())
			if !ok || !bytes.Equal(ev.Body, payload) {
				t.Fatalf("expected VerifiedEvent with payload, got ok=%v ev=%+v", ok, ev)
			}
			return &web.Response{Status: http.StatusAccepted}
		})

		if !called || res.Status != http.StatusAccepted {
			t.Fatalf("expected 202 Accepted, got called=%v status=%d", called, res.Status)
		}
	})

	t.Run("valid generic HMAC scheme with HMACConfig", func(t *testing.T) {
		secret := "hmac-secret-123"
		payload := []byte(`{"ping":true}`)
		ts := strconv.FormatInt(now.Unix(), 10)
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(ts + "."))
		mac.Write(payload)
		sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))

		mw := VerifyWebhook{
			Scheme:  inbound.SchemeHMAC,
			Secrets: []string{secret},
			HMACConfig: &inbound.HMACConfig{
				HeaderName:      "X-Custom-Sig",
				Hash:            inbound.HashSHA256,
				Encoding:        inbound.EncodingHex,
				Prefix:          "sha256=",
				IDHeader:        "X-Custom-ID",
				TimestampHeader: "X-Custom-Timestamp",
				SignedTemplate:  "timestamp.body",
			},
			Clock: clk,
		}

		req := httptest.NewRequest(http.MethodPost, "/webhooks/hmac", bytes.NewReader(payload))
		req.Header.Set("X-Custom-Sig", sig)
		req.Header.Set("X-Custom-ID", "evt-hmac-1")
		req.Header.Set("X-Custom-Timestamp", ts)

		var gotID string
		res := mw.Handle(&web.Request{Request: req}, func(r *web.Request) *web.Response {
			ev, ok := inbound.VerifiedEventFromContext(r.Context())
			if !ok {
				t.Fatal("missing VerifiedEvent")
			}
			gotID = ev.ID
			return &web.Response{Status: http.StatusOK}
		})

		if res.Status != http.StatusOK || gotID != "evt-hmac-1" {
			t.Fatalf("expected 200 and id evt-hmac-1, got status=%d id=%q", res.Status, gotID)
		}
	})

	t.Run("invalid signature returns 401 and does not call dedup", func(t *testing.T) {
		dedup := inbound.NewMemoryDeduplicator(inbound.WithMemoryDedupClock(clk))
		mw := VerifyWebhook{
			Scheme:       inbound.SchemeStandardWebhooks,
			Secrets:      []string{"whsec_dGVzdC1zZWNyZXQta2V5LTEyMzQ1Njc4OTA="},
			Deduplicate:  true,
			Deduplicator: dedup,
			Clock:        clk,
		}

		payload := []byte(`{"bad":true}`)
		req := httptest.NewRequest(http.MethodPost, "/webhooks/standard", bytes.NewReader(payload))
		req.Header.Set("webhook-id", "msg_bad_sig")
		req.Header.Set("webhook-timestamp", strconv.FormatInt(now.Unix(), 10))
		req.Header.Set("webhook-signature", "v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")

		var called bool
		res := mw.Handle(&web.Request{Request: req}, func(*web.Request) *web.Response {
			called = true
			return &web.Response{Status: http.StatusOK}
		})
		if called || res.Status != http.StatusUnauthorized {
			t.Fatalf("expected 401 without calling next, got called=%v status=%d", called, res.Status)
		}

		// Verify the invalid request did not poison the deduplicator.
		recorded, err := dedup.RecordIfAbsent(context.Background(), string(inbound.SchemeStandardWebhooks), "msg_bad_sig", now, now.Add(time.Hour))
		if err != nil || !recorded {
			t.Fatalf("expected dedup entry to remain unrecorded after failed sig, got recorded=%v err=%v", recorded, err)
		}
	})

	t.Run("missing header returns 400", func(t *testing.T) {
		mw := VerifyWebhook{
			Scheme:  inbound.SchemeStandardWebhooks,
			Secrets: []string{"whsec_dGVzdC1zZWNyZXQta2V5LTEyMzQ1Njc4OTA="},
			Clock:   clk,
		}
		req := httptest.NewRequest(http.MethodPost, "/webhooks/standard", bytes.NewBufferString(`{}`))
		res := mw.Handle(&web.Request{Request: req}, func(*web.Request) *web.Response {
			t.Fatal("next should not be called")
			return nil
		})
		if res.Status != http.StatusBadRequest {
			t.Fatalf("expected 400 Bad Request, got %d", res.Status)
		}
	})

	t.Run("invalid verifier config returns redacted 500", func(t *testing.T) {
		mw := VerifyWebhook{
			Scheme:  inbound.SchemeStandardWebhooks,
			Secrets: []string{"!!!not-base64!!!"},
			Clock:   clk,
		}
		req := httptest.NewRequest(http.MethodPost, "/webhooks/standard", bytes.NewBufferString(`{}`))
		res := mw.Handle(&web.Request{Request: req}, func(*web.Request) *web.Response {
			t.Fatal("next should not be called")
			return nil
		})
		if res.Status != http.StatusInternalServerError {
			t.Fatalf("expected 500, got %d", res.Status)
		}
		if strings.Contains(string(res.Body), "inbound:") {
			t.Fatalf("expected raw error hidden from 500 body, got %q", string(res.Body))
		}
	})

	t.Run("Stripe Deduplicate auto-wires StripeJSONIDExtractor and releases on 5xx/panic", func(t *testing.T) {
		secret := "whsec_stripe_auto_dedup"
		payload := []byte(`{"id":"evt_stripe_auto","type":"charge.succeeded"}`)
		ts := strconv.FormatInt(now.Unix(), 10)
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(ts + "."))
		mac.Write(payload)
		sig := hex.EncodeToString(mac.Sum(nil))

		dedup := inbound.NewMemoryDeduplicator(inbound.WithMemoryDedupClock(clk))
		mw := VerifyWebhook{
			Scheme:       inbound.SchemeStripe,
			Secrets:      []string{secret},
			Deduplicate:  true,
			Deduplicator: dedup,
			Clock:        clk,
		}

		newReq := func() *web.Request {
			req := httptest.NewRequest(http.MethodPost, "/webhooks/stripe", bytes.NewReader(payload))
			req.Header.Set("Stripe-Signature", fmt.Sprintf("t=%s,v1=%s", ts, sig))
			return &web.Request{Request: req}
		}

		// First call returns 500 -> releases dedup marker.
		res1 := mw.Handle(newReq(), func(r *web.Request) *web.Response {
			ev, _ := inbound.VerifiedEventFromContext(r.Context())
			if ev.ID != "evt_stripe_auto" {
				t.Fatalf("expected auto-extracted Stripe ID, got %q", ev.ID)
			}
			return &web.Response{Status: http.StatusInternalServerError}
		})
		if res1.Status != http.StatusInternalServerError {
			t.Fatalf("expected 500, got %d", res1.Status)
		}

		// Second call panics -> releases dedup marker and re-panics.
		var panicked any
		func() {
			defer func() { panicked = recover() }()
			mw.Handle(newReq(), func(*web.Request) *web.Response {
				panic("handler boom")
			})
		}()
		if panicked != "handler boom" {
			t.Fatalf("expected re-panic, got %v", panicked)
		}

		// Third call succeeds (marker was released both times).
		res3 := mw.Handle(newReq(), func(*web.Request) *web.Response {
			return &web.Response{Status: http.StatusCreated}
		})
		if res3.Status != http.StatusCreated {
			t.Fatalf("expected 201 after dedup releases, got %d", res3.Status)
		}
	})

	t.Run("oversized body returns 413", func(t *testing.T) {
		secret := "whsec_dGVzdC1zZWNyZXQta2V5LTEyMzQ1Njc4OTA="
		payload := bytes.Repeat([]byte("a"), 64)
		hdrs, err := outbound.SignStandardWebhooks("msg_big", now, payload, secret)
		if err != nil {
			t.Fatalf("SignStandardWebhooks: %v", err)
		}

		mw := VerifyWebhook{
			Scheme:       inbound.SchemeStandardWebhooks,
			Secrets:      []string{secret},
			MaxBodyBytes: 32,
			Clock:        clk,
		}
		req := httptest.NewRequest(http.MethodPost, "/webhooks/standard", bytes.NewReader(payload))
		req.Header = hdrs

		res := mw.Handle(&web.Request{Request: req}, func(*web.Request) *web.Response {
			t.Fatal("next should not be called on 413")
			return nil
		})
		if res.Status != http.StatusRequestEntityTooLarge {
			t.Fatalf("expected 413 Payload Too Large, got %d", res.Status)
		}
	})

	t.Run("duplicate short-circuit 200 and reject 409", func(t *testing.T) {
		secret := "whsec_dGVzdC1zZWNyZXQta2V5LTEyMzQ1Njc4OTA="
		payload := []byte(`{"id":"evt_dup"}`)
		hdrs, err := outbound.SignStandardWebhooks("msg_dup_1", now, payload, secret)
		if err != nil {
			t.Fatalf("SignStandardWebhooks: %v", err)
		}

		dedup := inbound.NewMemoryDeduplicator(inbound.WithMemoryDedupClock(clk))
		mwShortCircuit := VerifyWebhook{
			Scheme:       inbound.SchemeStandardWebhooks,
			Secrets:      []string{secret},
			Deduplicate:  true,
			Deduplicator: dedup,
			DedupTTL:     time.Hour,
			DedupSource:  "orders",
			Clock:        clk,
		}

		var nextCalls atomic.Int32
		next := func(*web.Request) *web.Response {
			nextCalls.Add(1)
			return &web.Response{Status: http.StatusCreated, Body: []byte("processed")}
		}

		req1 := httptest.NewRequest(http.MethodPost, "/webhooks/standard", bytes.NewReader(payload))
		req1.Header = hdrs.Clone()
		res1 := mwShortCircuit.Handle(&web.Request{Request: req1}, next)
		if res1.Status != http.StatusCreated || nextCalls.Load() != 1 {
			t.Fatalf("first call expected 201 and 1 call, got status=%d calls=%d", res1.Status, nextCalls.Load())
		}

		// Duplicate defaults to 200 OK short-circuit without calling next.
		req2 := httptest.NewRequest(http.MethodPost, "/webhooks/standard", bytes.NewReader(payload))
		req2.Header = hdrs.Clone()
		res2 := mwShortCircuit.Handle(&web.Request{Request: req2}, next)
		if res2.Status != http.StatusOK || nextCalls.Load() != 1 {
			t.Fatalf("duplicate short-circuit expected 200 and 1 total call, got status=%d calls=%d", res2.Status, nextCalls.Load())
		}

		// RejectDuplicates=true returns 409 Conflict.
		mwReject := mwShortCircuit
		mwReject.RejectDuplicates = true
		req3 := httptest.NewRequest(http.MethodPost, "/webhooks/standard", bytes.NewReader(payload))
		req3.Header = hdrs.Clone()
		res3 := mwReject.Handle(&web.Request{Request: req3}, next)
		if res3.Status != http.StatusConflict || nextCalls.Load() != 1 {
			t.Fatalf("duplicate reject expected 409 and 1 total call, got status=%d calls=%d", res3.Status, nextCalls.Load())
		}
	})

	t.Run("expired timestamp returns 401 and pre-built Verifier works", func(t *testing.T) {
		secret := "whsec_dGVzdC1zZWNyZXQta2V5LTEyMzQ1Njc4OTA="
		v, err := inbound.NewStandardWebhooks([]string{secret}, inbound.WithClock(clk), inbound.WithTolerance(time.Minute))
		if err != nil {
			t.Fatalf("NewStandardWebhooks: %v", err)
		}

		payload := []byte(`{"expired":true}`)
		oldHdrs, err := outbound.SignStandardWebhooks("msg_old", now.Add(-10*time.Minute), payload, secret)
		if err != nil {
			t.Fatalf("SignStandardWebhooks: %v", err)
		}

		mw := VerifyWebhook{Verifier: v}
		req := httptest.NewRequest(http.MethodPost, "/webhooks/standard", bytes.NewReader(payload))
		req.Header = oldHdrs

		res := mw.Handle(&web.Request{Request: req}, func(*web.Request) *web.Response {
			t.Fatal("next should not be called on expired timestamp")
			return nil
		})
		if res.Status != http.StatusUnauthorized {
			t.Fatalf("expected 401 Unauthorized on expired timestamp, got %d", res.Status)
		}
	})

	t.Run("Deduplicate resolves StoreDeduplicator from request context", func(t *testing.T) {
		pgDrv := &fakeLaravelDriver{scheme: "testpg", dialect: db.Postgres}
		app, err := laravel.New(laravel.Options{
			Env:     config.NewEnv(nil),
			Drivers: []db.Driver{pgDrv},
			Configure: func(cfg *config.Config, _ *config.Env) {
				cfg.Database.URL = "testpg://localhost/app"
			},
		})
		if err != nil {
			t.Fatalf("laravel.New: %v", err)
		}
		defer func() { _ = app.Close() }()

		secret := "whsec_dGVzdC1zZWNyZXQta2V5LTEyMzQ1Njc4OTA="
		payload := []byte(`{"store_dedup":true}`)
		hdrs, err := outbound.SignStandardWebhooks("msg_store_dedup", now, payload, secret)
		if err != nil {
			t.Fatalf("SignStandardWebhooks: %v", err)
		}

		mw := VerifyWebhook{
			Scheme:      inbound.SchemeStandardWebhooks,
			Secrets:     []string{secret},
			Deduplicate: true,
			Clock:       clk,
		}
		req := httptest.NewRequest(http.MethodPost, "/webhooks/standard", bytes.NewReader(payload)).WithContext(app.Context(context.Background()))
		req.Header = hdrs

		// fakeConn returns RowsAffected(0) on INSERT, so RecordIfAbsent returns false (duplicate) -> 200 OK short-circuit.
		res := mw.Handle(&web.Request{Request: req}, func(*web.Request) *web.Response {
			return &web.Response{Status: http.StatusCreated}
		})
		if res.Status != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", res.Status)
		}
		if !pgDrv.sawExecSubstring("webhook_inbound_events") {
			t.Fatalf("expected query touching webhook_inbound_events, got %v", pgDrv.execQueries())
		}
	})
}

type stubDBTX struct {
	core.DBTX
}

func TestTxExtractorAndStoresFromContext(t *testing.T) {
	t.Run("plain context returns nil and ErrDatabaseUnavailable", func(t *testing.T) {
		ctx := context.Background()
		if got := TxExtractor("")(ctx); got != nil {
			t.Fatalf("expected nil on plain context, got %v", got)
		}
		if got := TxExtractor("reporting")(ctx); got != nil {
			t.Fatalf("expected nil on plain context for named connection, got %v", got)
		}
		if _, err := StoresFromContext(ctx, Config{}); !errors.Is(err, ErrDatabaseUnavailable) {
			t.Fatalf("expected ErrDatabaseUnavailable on plain context, got %v", err)
		}
		if err := migrateFromContext(ctx, Config{}); !errors.Is(err, ErrDatabaseUnavailable) {
			t.Fatalf("expected ErrDatabaseUnavailable from migrateFromContext on plain context, got %v", err)
		}
	})

	t.Run("core.WithTx takes precedence", func(t *testing.T) {
		fake := &stubDBTX{}
		ctx := core.WithTx(context.Background(), fake)
		if got := TxExtractor("")(ctx); got != fake {
			t.Fatalf("expected core.WithTx value, got %v", got)
		}
		if got := TxExtractor("reporting")(ctx); got != fake {
			t.Fatalf("expected core.WithTx value for named connection, got %v", got)
		}
	})

	t.Run("named connection transaction isolation, dialect routing, and Enqueue", func(t *testing.T) {
		pgDrv := &fakeLaravelDriver{scheme: "testpg", dialect: db.Postgres}
		myDrv := &fakeLaravelDriver{scheme: "testmy", dialect: db.MySQL}
		mariaDrv := &fakeLaravelDriver{scheme: "testmaria", dialect: db.MariaDB}
		sqliteDrv := &fakeLaravelDriver{scheme: "testsqlite", dialect: db.SQLite}

		app, err := laravel.New(laravel.Options{
			Env:     config.NewEnv(nil),
			Drivers: []db.Driver{pgDrv, myDrv, mariaDrv, sqliteDrv},
			Configure: func(cfg *config.Config, _ *config.Env) {
				cfg.Database.URL = "testpg://localhost/app"
				cfg.Database.Connections = map[string]config.Connection{
					"reporting": {URL: "testmy://localhost/reporting"},
					"mariadb":   {URL: "testmaria://localhost/maria"},
					"sqlite":    {URL: "testsqlite://localhost/local"},
				}
			},
		})
		if err != nil {
			t.Fatalf("laravel.New: %v", err)
		}
		defer func() { _ = app.Close() }()

		appCtx := app.Context(context.Background())

		if got := TxExtractor("")(appCtx); got != nil {
			t.Fatalf("expected nil outside tx for default connection, got %v", got)
		}
		if got := TxExtractor("reporting")(appCtx); got != nil {
			t.Fatalf("expected nil outside tx for named connection, got %v", got)
		}

		err = db.Transaction(appCtx, func(txCtx context.Context) error {
			if got := TxExtractor("")(txCtx); got == nil {
				t.Fatal("expected non-nil tx for default connection inside tx")
			}
			if got := TxExtractor("reporting")(txCtx); got != nil {
				t.Fatalf("expected nil for 'reporting' inside default tx, got %v", got)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("default db.Transaction: %v", err)
		}

		// StoresFromContext binds its extractor to the resolved pool (default conn must NOT inherit reporting tx,
		// and reporting conn must NOT inherit default tx).
		defaultStore, err := StoresFromContext(appCtx, Config{})
		if err != nil {
			t.Fatalf("StoresFromContext default: %v", err)
		}
		reportingStore, err := StoresFromContext(appCtx, Config{Connection: "reporting"})
		if err != nil {
			t.Fatalf("StoresFromContext reporting: %v", err)
		}

		// Inside default tx: reportingStore must NOT use default tx; defaultStore MUST use default tx.
		err = db.Transaction(appCtx, func(txCtx context.Context) error {
			pgDrv.resetExecs()
			myDrv.resetExecs()
			_ = defaultStore.DeleteInbound(txCtx, "src", "evt")
			if !pgDrv.sawExecInTx("webhook_inbound_events") {
				t.Fatal("defaultStore did not execute inside default transaction")
			}

			pgDrv.resetExecs()
			myDrv.resetExecs()
			_ = reportingStore.DeleteInbound(txCtx, "src", "evt")
			if pgDrv.sawExecSubstring("webhook_inbound_events") || myDrv.sawExecInTx("webhook_inbound_events") {
				t.Fatal("reportingStore leaked transaction from default connection")
			}

			// RefreshDatabase / AsCommitted() scenario: frame may be nil, yet conn.InTransaction() is true.
			committedCtx := db.From(txCtx).AsCommitted().Context(txCtx)
			if got := TxExtractor("")(committedCtx); got == nil {
				t.Fatal("expected TxExtractor(\"\") to return active tx under AsCommitted()")
			}
			pgDrv.resetExecs()
			_ = defaultStore.DeleteInbound(committedCtx, "src", "evt")
			if !pgDrv.sawExecInTx("webhook_inbound_events") {
				t.Fatal("defaultStore did not execute inside AsCommitted() transaction")
			}
			return nil
		})
		if err != nil {
			t.Fatalf("default AsCommitted db.Transaction: %v", err)
		}

		reportingCtx := db.Connection(appCtx, "reporting")
		err = db.Transaction(reportingCtx, func(txCtx context.Context) error {
			if got := TxExtractor("reporting")(txCtx); got == nil {
				t.Fatal("expected non-nil tx for 'reporting' inside reporting tx")
			}
			if got := TxExtractor("mariadb")(txCtx); got != nil {
				t.Fatalf("expected nil for 'mariadb' inside reporting tx, got %v", got)
			}
			if got := TxExtractor("")(db.Outside(txCtx)); got != nil {
				t.Fatalf("expected nil after db.Outside, got %v", got)
			}
			// Execute a write on defaultStore while reporting tx is active: it must NOT use reporting tx.
			pgDrv.resetExecs()
			myDrv.resetExecs()
			_ = defaultStore.DeleteInbound(txCtx, "src", "evt")
			if myDrv.sawExecSubstring("webhook_inbound_events") || pgDrv.sawExecInTx("webhook_inbound_events") {
				t.Fatal("defaultStore leaked transaction from named 'reporting' connection")
			}
			pgDrv.resetExecs()
			myDrv.resetExecs()
			_ = reportingStore.DeleteInbound(txCtx, "src", "evt")
			if !myDrv.sawExecInTx("webhook_inbound_events") {
				t.Fatal("reportingStore did not execute inside reporting transaction")
			}
			return nil
		})
		if err != nil {
			t.Fatalf("reporting db.Transaction: %v", err)
		}

		for _, tc := range []struct {
			name string
			cfg  Config
		}{
			{name: "postgres", cfg: Config{Schema: "wh", TablePrefix: "app"}},
			{name: "mysql", cfg: Config{Connection: "reporting", TablePrefix: "app"}},
			{name: "mariadb", cfg: Config{Connection: "mariadb"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				pkg := New(tc.cfg)
				if _, err := pkg.Store(appCtx); err != nil {
					t.Fatalf("pkg.Store: %v", err)
				}
				if err := migrateFromContext(appCtx, tc.cfg); err != nil {
					t.Fatalf("migrateFromContext: %v", err)
				}
			})
		}

		if _, err := StoresFromContext(appCtx, Config{Connection: "sqlite"}); !errors.Is(err, ErrUnsupportedDialect) {
			t.Fatalf("expected ErrUnsupportedDialect from StoresFromContext, got %v", err)
		}
		if err := migrateFromContext(appCtx, Config{Connection: "sqlite"}); !errors.Is(err, ErrUnsupportedDialect) {
			t.Fatalf("expected ErrUnsupportedDialect from migrateFromContext, got %v", err)
		}

		// Verify Package.Enqueue executes inside db.Transaction (uses tx conn).
		pgDrv.resetExecs()
		pgDrv.setQueryRow([]driver.Value{
			"ep-1", "https://example.com/hook", "sec", "", nil,
			[]byte("[]"), "active", int64(0), "closed", nil, nil, "", []byte("{}"),
			time.Now().UTC(), time.Now().UTC(),
		})
		pkg := New(Config{})
		err = db.Transaction(appCtx, func(txCtx context.Context) error {
			ids, err := pkg.Enqueue(txCtx, outbound.EnqueueRequest{
				EndpointID: "ep-1",
				EventType:  "order.paid",
				Payload:    []byte(`{"ok":true}`),
			})
			if err != nil {
				return err
			}
			if len(ids) != 1 || ids[0] == "" {
				t.Fatalf("expected 1 delivery id, got %v", ids)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("pkg.Enqueue inside db.Transaction: %v", err)
		}
		if !pgDrv.sawExecSubstring(`INSERT INTO "webhook_deliveries"`) {
			t.Fatalf(`expected INSERT INTO "webhook_deliveries" on driver, got queries=%v`, pgDrv.execQueries())
		}
	})
}

func TestDispatchCommand(t *testing.T) {
	store := core.NewMemoryStore()
	var received atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ctx := context.Background()
	now := time.Now().UTC()
	if err := store.CreateEndpoint(ctx, core.Endpoint{
		ID:        "ep-dispatch",
		URL:       srv.URL,
		Secret:    "whsec_dGVzdC1zZWNyZXQta2V5LTEyMzQ1Njc4OTA=",
		Status:    core.EndpointActive,
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreateEndpoint: %v", err)
	}
	if _, err := outbound.Enqueue(ctx, store, outbound.EnqueueRequest{
		EndpointID: "ep-dispatch",
		EventType:  "order.created",
		Payload:    []byte(`{"id":"ord-1"}`),
	}); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	runCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	go func() {
		for received.Load() == 0 && runCtx.Err() == nil {
			time.Sleep(10 * time.Millisecond)
		}
		cancel()
	}()

	cmd := &dispatchCommand{
		cfg: Config{
			WorkerID:                "worker-test",
			BatchSize:               10,
			PollInterval:            15 * time.Millisecond,
			LeaseDuration:           time.Second,
			AllowHTTP:               true,
			AllowLoopbackForTesting: true,
		},
		storeOverride: store,
	}

	_, stderr, err := runCommandWithFlags(t, runCtx, cmd)
	if err != nil {
		t.Fatalf("dispatchCommand.Run: %v", err)
	}
	if !strings.Contains(stderr, "Starting webhook dispatcher...") {
		t.Fatalf("expected startup log on stderr, got %q", stderr)
	}
	if received.Load() != 1 {
		t.Fatalf("expected 1 delivered webhook, got %d", received.Load())
	}
	deliveries, err := store.ListDeliveries(ctx, core.DeliveryFilter{EndpointID: "ep-dispatch"})
	if err != nil || len(deliveries) != 1 || deliveries[0].Status != core.DeliveryDelivered {
		t.Fatalf("expected delivered status, got %+v (err=%v)", deliveries, err)
	}
}

func TestReplayCommand(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	clk := fixedClock{now: now}

	seedStore := func(t *testing.T) *core.MemoryStore {
		t.Helper()
		store := core.NewMemoryStore()
		ctx := context.Background()
		_ = store.CreateEndpoint(ctx, core.Endpoint{
			ID: "ep-active", URL: "https://example.com/a", Secret: "s1", Status: core.EndpointActive, CreatedAt: now, UpdatedAt: now,
		})
		_ = store.CreateEndpoint(ctx, core.Endpoint{
			ID: "ep-disabled", URL: "https://example.com/b", Secret: "s2", Status: core.EndpointDisabled, DisabledReason: "too many failures", CreatedAt: now, UpdatedAt: now,
		})
		_ = store.InsertDeliveries(ctx, []core.Delivery{
			{ID: "dlv-active-dead", EndpointID: "ep-active", EventType: "e", Payload: []byte("{}"), Status: core.DeliveryDead, Attempts: 5, MaxAttempts: 5, AvailableAt: now, CreatedAt: now},
			{ID: "dlv-disabled-dead-1", EndpointID: "ep-disabled", EventType: "e", Payload: []byte("{}"), Status: core.DeliveryDead, Attempts: 5, MaxAttempts: 5, AvailableAt: now, CreatedAt: now},
			{ID: "dlv-disabled-dead-2", EndpointID: "ep-disabled", EventType: "e", Payload: []byte("{}"), Status: core.DeliveryDead, Attempts: 5, MaxAttempts: 5, AvailableAt: now, CreatedAt: now},
		})
		return store
	}

	t.Run("replay by -id warns when endpoint is disabled", func(t *testing.T) {
		store := seedStore(t)
		cmd := &replayCommand{storeOverride: store, clock: clk}
		_, stderr, err := runCommandWithFlags(t, context.Background(), cmd, "-id", "dlv-disabled-dead-1")
		if err != nil {
			t.Fatalf("replay by id: %v", err)
		}
		if !strings.Contains(stderr, "disabled") || !strings.Contains(stderr, "Replayed delivery dlv-disabled-dead-1") {
			t.Fatalf("expected disabled warning and success in stderr, got %q", stderr)
		}
		d, _ := store.GetDelivery(context.Background(), "dlv-disabled-dead-1")
		if d.Status != core.DeliveryPending || d.Attempts != 0 {
			t.Fatalf("expected pending with 0 attempts, got %+v", d)
		}
	})

	t.Run("replay rejects invalid flag combinations", func(t *testing.T) {
		store := seedStore(t)
		cmd := &replayCommand{storeOverride: store, clock: clk}
		if _, _, err := runCommandWithFlags(t, context.Background(), cmd, "-id", "d1", "-endpoint", "ep-1"); err == nil {
			t.Fatal("expected error for mutually exclusive -id and -endpoint")
		}
		cmd2 := &replayCommand{storeOverride: store, clock: clk}
		if _, _, err := runCommandWithFlags(t, context.Background(), cmd2, "-enable-endpoint"); err == nil {
			t.Fatal("expected error for -enable-endpoint without -id or -endpoint")
		}
	})

	t.Run("replay by -id with -enable-endpoint enables endpoint first", func(t *testing.T) {
		store := seedStore(t)
		cmd := &replayCommand{storeOverride: store, clock: clk}
		_, stderr, err := runCommandWithFlags(t, context.Background(), cmd, "-id", "dlv-disabled-dead-1", "-enable-endpoint")
		if err != nil {
			t.Fatalf("replay by id with enable-endpoint: %v", err)
		}
		if strings.Contains(stderr, "is disabled") {
			t.Fatalf("did not expect disabled warning when -enable-endpoint is used, got %q", stderr)
		}
		if !strings.Contains(stderr, "Replayed delivery dlv-disabled-dead-1") {
			t.Fatalf("expected replay confirmation, got %q", stderr)
		}
		ep, err := store.GetEndpoint(context.Background(), "ep-disabled")
		if err != nil || ep.Status != core.EndpointActive {
			t.Fatalf("expected endpoint enabled, got ep=%+v err=%v", ep, err)
		}
		d, _ := store.GetDelivery(context.Background(), "dlv-disabled-dead-1")
		if d.Status != core.DeliveryPending || d.Attempts != 0 {
			t.Fatalf("expected pending with 0 attempts, got %+v", d)
		}
	})

	t.Run("replay by -id with -enable-endpoint via MemoryStore", func(t *testing.T) {
		store := seedStore(t)
		cmd := &replayCommand{storeOverride: store, clock: clk}
		_, stderr, err := runCommandWithFlags(t, context.Background(), cmd, "-id", "dlv-disabled-dead-1", "-enable-endpoint")
		if err != nil {
			t.Fatalf("replay by id with enable-endpoint: %v", err)
		}
		if strings.Contains(stderr, "is disabled") {
			t.Fatalf("did not expect disabled warning when -enable-endpoint is used, got %q", stderr)
		}
		ep, err := store.GetEndpoint(context.Background(), "ep-disabled")
		if err != nil || ep.Status != core.EndpointActive {
			t.Fatalf("expected endpoint enabled, got ep=%+v err=%v", ep, err)
		}
		d, _ := store.GetDelivery(context.Background(), "dlv-disabled-dead-1")
		if d.Status != core.DeliveryPending || d.Attempts != 0 {
			t.Fatalf("expected pending with 0 attempts, got %+v", d)
		}
	})

	t.Run("replay by -endpoint with -enable-endpoint enables endpoint first", func(t *testing.T) {
		store := seedStore(t)
		cmd := &replayCommand{storeOverride: store, clock: clk}
		_, stderr, err := runCommandWithFlags(t, context.Background(), cmd, "-endpoint", "ep-disabled", "-limit", "1", "-enable-endpoint")
		if err != nil {
			t.Fatalf("replay with enable-endpoint: %v", err)
		}
		if strings.Contains(stderr, "disabled") {
			t.Fatalf("did not expect disabled warning when -enable-endpoint is used, got %q", stderr)
		}
		if !strings.Contains(stderr, "Replayed 1 dead deliveries") {
			t.Fatalf("expected replayed count 1, got %q", stderr)
		}
		ep, err := store.GetEndpoint(context.Background(), "ep-disabled")
		if err != nil || ep.Status != core.EndpointActive {
			t.Fatalf("expected endpoint enabled, got ep=%+v err=%v", ep, err)
		}
		d1, _ := store.GetDelivery(context.Background(), "dlv-disabled-dead-1")
		d2, _ := store.GetDelivery(context.Background(), "dlv-disabled-dead-2")
		if d1.Status != core.DeliveryPending || d2.Status != core.DeliveryDead {
			t.Fatalf("expected limit=1 to replay only first dead delivery, got d1=%s d2=%s", d1.Status, d2.Status)
		}
	})

	t.Run("replay all endpoints without -enable-endpoint warns on disabled target", func(t *testing.T) {
		store := seedStore(t)
		cmd := &replayCommand{storeOverride: store, clock: clk}
		_, stderr, err := runCommandWithFlags(t, context.Background(), cmd, "-limit", "100")
		if err != nil {
			t.Fatalf("replay all: %v", err)
		}
		if !strings.Contains(stderr, "ep-disabled") || !strings.Contains(stderr, "Replayed 3 dead deliveries") {
			t.Fatalf("expected warning for ep-disabled and 3 replayed, got %q", stderr)
		}
	})
}

func TestPruneCommand(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	clk := fixedClock{now: now}
	store := core.NewMemoryStore()
	ctx := context.Background()

	oldTime := now.Add(-10 * 24 * time.Hour)
	recentTime := now.Add(-2 * 24 * time.Hour)

	_ = store.InsertDeliveries(ctx, []core.Delivery{
		{ID: "dlv-old", EndpointID: "ep-1", EventType: "e", Payload: []byte("{}"), Status: core.DeliveryDelivered, AvailableAt: oldTime, CreatedAt: oldTime, DeliveredAt: &oldTime},
		{ID: "dlv-recent", EndpointID: "ep-1", EventType: "e", Payload: []byte("{}"), Status: core.DeliveryDelivered, AvailableAt: recentTime, CreatedAt: recentTime, DeliveredAt: &recentTime},
	})
	_, _ = store.RecordIfAbsent(ctx, "standard", "in-old", oldTime.Add(-time.Hour), oldTime)
	_, _ = store.RecordIfAbsent(ctx, "standard", "in-recent", recentTime, now.Add(time.Hour))

	cmd := &pruneCommand{
		cfg:           Config{}, // default 7 days
		storeOverride: store,
		clock:         clk,
	}
	_, stderr, err := runCommandWithFlags(t, ctx, cmd)
	if err != nil {
		t.Fatalf("pruneCommand.Run: %v", err)
	}
	if !strings.Contains(stderr, "Pruned deliveries=1 inbound=1") {
		t.Fatalf("expected Pruned deliveries=1 inbound=1, got %q", stderr)
	}

	if _, err := store.GetDelivery(ctx, "dlv-old"); !errors.Is(err, core.ErrDeliveryNotFound) {
		t.Fatal("expected dlv-old to be pruned")
	}
	if _, err := store.GetDelivery(ctx, "dlv-recent"); err != nil {
		t.Fatal("expected dlv-recent to be retained")
	}

	// Verify batch looping with -limit=2 and -older-than.
	for i := 0; i < 5; i++ {
		id := fmt.Sprintf("dlv-batch-%d", i)
		_ = store.InsertDeliveries(ctx, []core.Delivery{
			{ID: id, EndpointID: "ep-1", EventType: "e", Payload: []byte("{}"), Status: core.DeliveryDelivered, AvailableAt: oldTime, CreatedAt: oldTime, DeliveredAt: &oldTime},
		})
	}
	for i := 0; i < 3; i++ {
		_, _ = store.RecordIfAbsent(ctx, "standard", fmt.Sprintf("in-batch-%d", i), oldTime.Add(-time.Hour), oldTime)
	}
	batchCmd := &pruneCommand{storeOverride: store, clock: clk}
	_, stderr, err = runCommandWithFlags(t, ctx, batchCmd, "-limit", "2", "-older-than", "72h")
	if err != nil {
		t.Fatalf("batch pruneCommand.Run: %v", err)
	}
	if !strings.Contains(stderr, "Pruned deliveries=5 inbound=3") {
		t.Fatalf("expected batch loop to prune all 5 deliveries and 3 inbound, got %q", stderr)
	}
}

type recordedExec struct {
	query string
	inTx  bool
	args  []driver.NamedValue
}

type fakeLaravelDriver struct {
	scheme  string
	dialect db.Dialect

	mu       sync.Mutex
	execs    []recordedExec
	queryRow []driver.Value
}

func (d *fakeLaravelDriver) Schemes() []string { return []string{d.scheme} }

func (d *fakeLaravelDriver) Open(_ db.Config) (*sql.DB, db.Dialect, error) {
	return sql.OpenDB(fakeConnector{drv: d}), d.dialect, nil
}

func (d *fakeLaravelDriver) Failure(_ error) db.Failure { return db.OtherFailure }

func (d *fakeLaravelDriver) Code(_ error) string { return "" }

func (d *fakeLaravelDriver) resetExecs() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.execs = nil
}

func (d *fakeLaravelDriver) setQueryRow(vals []driver.Value) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.queryRow = vals
}

func (d *fakeLaravelDriver) recordExec(q string, inTx bool, args []driver.NamedValue) {
	d.mu.Lock()
	defer d.mu.Unlock()
	copied := make([]driver.NamedValue, len(args))
	copy(copied, args)
	d.execs = append(d.execs, recordedExec{query: q, inTx: inTx, args: copied})
}

func (d *fakeLaravelDriver) lastMaxAttempts() any {
	d.mu.Lock()
	defer d.mu.Unlock()
	for i := len(d.execs) - 1; i >= 0; i-- {
		if strings.Contains(d.execs[i].query, "webhook_deliveries") && len(d.execs[i].args) > 7 {
			return d.execs[i].args[7].Value
		}
	}
	return nil
}

func (d *fakeLaravelDriver) execQueries() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]string, len(d.execs))
	for i, e := range d.execs {
		out[i] = e.query
	}
	return out
}

func (d *fakeLaravelDriver) sawExecSubstring(sub string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, e := range d.execs {
		if strings.Contains(e.query, sub) {
			return true
		}
	}
	return false
}

func (d *fakeLaravelDriver) sawExecInTx(sub string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, e := range d.execs {
		if e.inTx && strings.Contains(e.query, sub) {
			return true
		}
	}
	return false
}

type fakeConnector struct {
	drv *fakeLaravelDriver
}

func (c fakeConnector) Connect(_ context.Context) (driver.Conn, error) {
	return &fakeConn{drv: c.drv}, nil
}
func (fakeConnector) Driver() driver.Driver { return nil }

type fakeConn struct {
	drv  *fakeLaravelDriver
	inTx bool
}

func (*fakeConn) Prepare(_ string) (driver.Stmt, error) { return nil, nil }
func (*fakeConn) Close() error                          { return nil }
func (c *fakeConn) Begin() (driver.Tx, error) {
	c.inTx = true
	return fakeTx{conn: c}, nil
}
func (c *fakeConn) BeginTx(_ context.Context, _ driver.TxOptions) (driver.Tx, error) {
	c.inTx = true
	return fakeTx{conn: c}, nil
}
func (c *fakeConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if c.drv != nil {
		c.drv.recordExec(query, c.inTx, args)
	}
	return driver.RowsAffected(0), nil
}
func (c *fakeConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	if strings.Contains(query, "GET_LOCK") || strings.Contains(query, "RELEASE_LOCK") {
		return &fakeRows{row: []driver.Value{int64(1)}}, nil
	}
	var row []driver.Value
	if c.drv != nil {
		c.drv.mu.Lock()
		if len(c.drv.queryRow) > 0 {
			row = make([]driver.Value, len(c.drv.queryRow))
			copy(row, c.drv.queryRow)
			c.drv.queryRow = nil
		}
		c.drv.mu.Unlock()
	}
	return &fakeRows{row: row}, nil
}

type fakeRows struct {
	row  []driver.Value
	done bool
}

func (r *fakeRows) Columns() []string {
	if len(r.row) == 15 {
		return []string{
			"id", "url", "secret", "previous_secret", "previous_secret_expires_at",
			"event_types", "status", "consecutive_failures", "circuit_state",
			"circuit_open_until", "disabled_at", "disabled_reason", "metadata",
			"created_at", "updated_at",
		}
	}
	return []string{"id"}
}
func (*fakeRows) Close() error { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if r.done || len(r.row) == 0 {
		return io.EOF
	}
	r.done = true
	copy(dest, r.row)
	return nil
}

type fakeTx struct {
	conn *fakeConn
}

func (t fakeTx) Commit() error   { t.conn.inTx = false; return nil }
func (t fakeTx) Rollback() error { t.conn.inTx = false; return nil }

func TestPruneCommandHonorsZeroOlderThan(t *testing.T) {
	store := core.NewMemoryStore()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	if err := store.CreateEndpoint(context.Background(), core.Endpoint{
		ID:           "ep-zero",
		URL:          "https://example.com/wh",
		Secret:       "whsec_dGVzdA==",
		EventTypes:   []string{"order.paid"},
		Status:       core.EndpointActive,
		CircuitState: core.CircuitClosed,
		CreatedAt:    now,
		UpdatedAt:    now,
	}); err != nil {
		t.Fatalf("CreateEndpoint: %v", err)
	}
	deliveredAt := now.Add(-time.Second)
	if err := store.InsertDeliveries(context.Background(), []core.Delivery{{
		ID:          "del-recent",
		EndpointID:  "ep-zero",
		EventType:   "order.paid",
		Status:      core.DeliveryDelivered,
		CreatedAt:   deliveredAt,
		AvailableAt: deliveredAt,
		DeliveredAt: &deliveredAt,
	}}); err != nil {
		t.Fatalf("InsertDeliveries: %v", err)
	}

	cmd := &pruneCommand{storeOverride: store, clock: fixedClock{now: now}}
	fs := flag.NewFlagSet("webhooks:prune", flag.ContinueOnError)
	cmd.Flags(fs)
	if err := fs.Parse([]string{"-older-than", "0s"}); err != nil {
		t.Fatalf("fs.Parse: %v", err)
	}
	var out, errBuf bytes.Buffer
	if err := cmd.Run(context.Background(), console.New(nil, &out, &errBuf)); err != nil {
		t.Fatalf("cmd.Run: %v", err)
	}
	if _, err := store.GetDelivery(context.Background(), "del-recent"); !errors.Is(err, core.ErrDeliveryNotFound) {
		t.Fatalf("expected recent delivered row pruned with -older-than 0s, got err=%v", err)
	}

	// Repeated Flags() calls must reset state and include default age in usage.
	fs2 := flag.NewFlagSet("webhooks:prune", flag.ContinueOnError)
	cmd.Flags(fs2)
	f := fs2.Lookup("older-than")
	if f == nil || !strings.Contains(f.Usage, defaultPruneAfter.String()) {
		t.Fatalf("expected -older-than usage to include default %s, got %+v", defaultPruneAfter, f)
	}
	if cmd.olderThanSet || cmd.olderThan != defaultPruneAfter {
		t.Fatalf("expected Flags() to reset olderThan state, got olderThan=%v set=%v", cmd.olderThan, cmd.olderThanSet)
	}
}

func TestDispatchCommandConfigWiringAndNilPool(t *testing.T) {
	store := core.NewMemoryStore()
	jitter := 0.25
	var errHandled atomic.Bool
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	cmd := &dispatchCommand{
		storeOverride: store,
		cfg: Config{
			Concurrency:        4,
			JitterFraction:     &jitter,
			DefaultMaxAttempts: 9,
			BlockedCIDRs:       []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
			ErrorHandler:       func(error) { errHandled.Store(true) },
			Logger:             logger,
		},
	}

	// Canceled ctx causes dispatcher.Run to return nil after validating all wired options.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out, errBuf bytes.Buffer
	if err := cmd.Run(ctx, console.New(nil, &out, &errBuf)); err != nil {
		t.Fatalf("dispatchCommand.Run with new Config fields: %v", err)
	}

	// Out-of-range JitterFraction is clamped to [0, 0.5] and accepted by NewDispatcher.
	highJitter := 0.9
	highCmd := &dispatchCommand{
		storeOverride: store,
		cfg:           Config{JitterFraction: &highJitter},
	}
	if err := highCmd.Run(ctx, console.New(nil, &out, &errBuf)); err != nil {
		t.Fatalf("expected dispatchCommand.Run to clamp JitterFraction=0.9 cleanly, got %v", err)
	}

	// Package.Enqueue forwards DefaultMaxAttempts to outbound.Enqueue.
	pgDrv := &fakeLaravelDriver{scheme: "testpgmax", dialect: db.Postgres}
	app, err := laravel.New(laravel.Options{
		Env:     config.NewEnv(nil),
		Drivers: []db.Driver{pgDrv},
		Configure: func(cfg *config.Config, _ *config.Env) {
			cfg.Database.URL = "testpgmax://localhost/app"
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	defer func() { _ = app.Close() }()
	pkg := New(Config{DefaultMaxAttempts: 7})
	appCtx := app.Context(context.Background())
	pgDrv.setQueryRow([]driver.Value{
		"ep-1", "https://example.com/hook", "sec", "", nil,
		[]byte("[]"), "active", int64(0), "closed", nil, nil, "", []byte("{}"),
		time.Now().UTC(), time.Now().UTC(),
	})
	ids, err := pkg.Enqueue(appCtx, outbound.EnqueueRequest{
		EndpointID: "ep-1",
		EventType:  "order.paid",
		Payload:    []byte(`{}`),
	})
	if err != nil || len(ids) != 1 {
		t.Fatalf("Package.Enqueue: ids=%v err=%v", ids, err)
	}
	if got := pgDrv.lastMaxAttempts(); got != int64(7) {
		t.Fatalf("expected DefaultMaxAttempts=7 forwarded to InsertDeliveries, got %v", got)
	}

	// Nil/empty context without a DB pool returns ErrDatabaseUnavailable.
	if _, err := StoresFromContext(context.Background(), Config{}); !errors.Is(err, ErrDatabaseUnavailable) {
		t.Fatalf("expected ErrDatabaseUnavailable for empty context, got %v", err)
	}
	//lint:ignore SA1012 intentionally verify nil context returns ErrDatabaseUnavailable
	//nolint:staticcheck // intentionally verify nil context returns ErrDatabaseUnavailable
	if _, err := safeResolveDB(nil, ""); !errors.Is(err, ErrDatabaseUnavailable) {
		t.Fatalf("expected ErrDatabaseUnavailable for nil context, got %v", err)
	}

	// Ended Laravel transaction must surface db.ErrTransactionEnded rather than falling back to pool.
	var endedCtx context.Context
	if err := db.Transaction(appCtx, func(txCtx context.Context) error {
		endedCtx = txCtx
		return nil
	}); err != nil {
		t.Fatalf("db.Transaction: %v", err)
	}
	st, err := StoresFromContext(appCtx, Config{})
	if err != nil {
		t.Fatalf("StoresFromContext: %v", err)
	}
	if _, err := st.RecordIfAbsent(endedCtx, "stripe", "evt-ended", time.Now(), time.Now().Add(time.Hour)); !errors.Is(err, db.ErrTransactionEnded) {
		t.Fatalf("expected ErrTransactionEnded on stale txCtx, got %v", err)
	}
}
