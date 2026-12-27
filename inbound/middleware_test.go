package inbound_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/vesforge/webhooks/inbound"
)

func TestVerifyRequestMaxBytesAndBodyRestoration(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	clk := fixedClock{now: now}
	rawSecret := []byte("0123456789abcdef0123456789abcdef")
	whsec := "whsec_" + base64.StdEncoding.EncodeToString(rawSecret)

	v, err := inbound.NewStandardWebhooks(
		[]string{whsec},
		inbound.WithClock(clk),
		inbound.WithMaxBodyBytes(32),
	)
	if err != nil {
		t.Fatalf("NewStandardWebhooks error: %v", err)
	}

	// Small body succeeds and restores r.Body for downstream reads (with w == nil).
	smallBody := []byte(`{"ok":true}`)
	req := httptest.NewRequest(http.MethodPost, "/webhooks", bytes.NewReader(smallBody))
	req.Header.Set("webhook-id", "msg_ok")
	req.Header.Set("webhook-timestamp", fmt.Sprintf("%d", now.Unix()))
	req.Header.Set("webhook-signature", signStandard(rawSecret, "msg_ok", now.Unix(), smallBody))

	ev, err := v.VerifyRequest(nil, req)
	if err != nil {
		t.Fatalf("VerifyRequest(nil, req) error: %v", err)
	}
	if ev.ID != "msg_ok" || string(ev.Body) != string(smallBody) {
		t.Fatalf("unexpected VerifiedEvent: %+v", ev)
	}
	reread, err := io.ReadAll(req.Body)
	if err != nil || string(reread) != string(smallBody) {
		t.Fatalf("expected restored r.Body=%q, got %q (err=%v)", smallBody, reread, err)
	}

	// Oversized body with w == nil returns ErrPayloadTooLarge.
	bigBody := bytes.Repeat([]byte("a"), 64)
	reqBigNil := httptest.NewRequest(http.MethodPost, "/webhooks", bytes.NewReader(bigBody))
	if _, err := v.VerifyRequest(nil, reqBigNil); !errors.Is(err, inbound.ErrPayloadTooLarge) {
		t.Fatalf("expected ErrPayloadTooLarge with w==nil, got %v", err)
	}

	// Oversized body with non-nil ResponseRecorder returns ErrPayloadTooLarge.
	rec := httptest.NewRecorder()
	reqBigRec := httptest.NewRequest(http.MethodPost, "/webhooks", bytes.NewReader(bigBody))
	if _, err := v.VerifyRequest(rec, reqBigRec); !errors.Is(err, inbound.ErrPayloadTooLarge) {
		t.Fatalf("expected ErrPayloadTooLarge with non-nil w, got %v", err)
	}
}

func TestMiddlewareStatusCodesContextAndDuplicateHandling(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	clk := fixedClock{now: now}
	rawSecret := []byte("0123456789abcdef0123456789abcdef")
	whsec := "whsec_" + base64.StdEncoding.EncodeToString(rawSecret)
	dedup := inbound.NewMemoryDeduplicator(inbound.WithMemoryDedupClock(clk))

	v, err := inbound.NewStandardWebhooks(
		[]string{whsec},
		inbound.WithClock(clk),
		inbound.WithMaxBodyBytes(64),
		inbound.WithDeduplicator(dedup),
	)
	if err != nil {
		t.Fatalf("NewStandardWebhooks error: %v", err)
	}

	var nextCalls int
	downstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalls++
		ev, ok := inbound.VerifiedEventFromContext(r.Context())
		if !ok {
			t.Fatalf("VerifiedEvent missing from request context")
		}
		raw, readErr := io.ReadAll(r.Body)
		if readErr != nil || string(raw) != string(ev.Body) {
			t.Fatalf("downstream body mismatch: raw=%q ev.Body=%q err=%v", raw, ev.Body, readErr)
		}
		w.WriteHeader(http.StatusAccepted)
	})

	handler := inbound.Middleware(v)(downstream)
	body := []byte(`{"id":"1"}`)

	newSignedReq := func(id string, ts int64, payload []byte) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/hook", bytes.NewReader(payload))
		r.Header.Set("webhook-id", id)
		r.Header.Set("webhook-timestamp", fmt.Sprintf("%d", ts))
		r.Header.Set("webhook-signature", signStandard(rawSecret, id, ts, payload))
		return r
	}

	// 1. Valid request -> downstream 202 Accepted.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, newSignedReq("evt_1", now.Unix(), body))
	if rec.Code != http.StatusAccepted || nextCalls != 1 {
		t.Fatalf("valid request: status=%d nextCalls=%d, want 202 and 1", rec.Code, nextCalls)
	}

	// 2. Duplicate request -> default 200 OK short-circuit (downstream NOT called).
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, newSignedReq("evt_1", now.Unix(), body))
	if rec.Code != http.StatusOK || nextCalls != 1 {
		t.Fatalf("duplicate default: status=%d nextCalls=%d, want 200 and 1", rec.Code, nextCalls)
	}

	// 3. Duplicate with WithRejectDuplicates(true) -> 409 Conflict.
	rejectHandler := v.Middleware(inbound.WithRejectDuplicates(true))(downstream)
	rec = httptest.NewRecorder()
	rejectHandler.ServeHTTP(rec, newSignedReq("evt_1", now.Unix(), body))
	if rec.Code != http.StatusConflict || nextCalls != 1 {
		t.Fatalf("duplicate reject: status=%d nextCalls=%d, want 409 and 1", rec.Code, nextCalls)
	}

	// 4. Duplicate with custom WithDuplicateHandler.
	customDupCalled := false
	customDupHandler := v.Middleware(inbound.WithDuplicateHandler(func(w http.ResponseWriter, _ *http.Request) {
		customDupCalled = true
		w.WriteHeader(http.StatusNoContent)
	}))(downstream)
	rec = httptest.NewRecorder()
	customDupHandler.ServeHTTP(rec, newSignedReq("evt_1", now.Unix(), body))
	if !customDupCalled || rec.Code != http.StatusNoContent {
		t.Fatalf("custom duplicate handler failed: called=%v status=%d", customDupCalled, rec.Code)
	}

	// 5. Missing header -> 400 Bad Request.
	rec = httptest.NewRecorder()
	badReq := httptest.NewRequest(http.MethodPost, "/hook", bytes.NewReader(body))
	handler.ServeHTTP(rec, badReq)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing header status=%d, want 400", rec.Code)
	}

	// 6. Invalid signature -> 401 Unauthorized.
	rec = httptest.NewRecorder()
	badSigReq := newSignedReq("evt_bad", now.Unix(), body)
	badSigReq.Header.Set("webhook-signature", "v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	handler.ServeHTTP(rec, badSigReq)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("invalid signature status=%d, want 401", rec.Code)
	}

	// 7. Oversized body -> 413 Request Entity Too Large.
	rec = httptest.NewRecorder()
	bigReq := httptest.NewRequest(http.MethodPost, "/hook", bytes.NewReader(bytes.Repeat([]byte("x"), 128)))
	handler.ServeHTTP(rec, bigReq)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status=%d, want 413", rec.Code)
	}

	// 8. Dedup store error -> 500 Internal Server Error.
	errSpy := &spyDeduplicator{err: errors.New("db down")}
	vErr, _ := inbound.NewStandardWebhooks([]string{whsec}, inbound.WithClock(clk), inbound.WithDeduplicator(errSpy))
	errHandler := inbound.Middleware(vErr)(downstream)
	rec = httptest.NewRecorder()
	errHandler.ServeHTTP(rec, newSignedReq("evt_500", now.Unix(), body))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("dedup store error status=%d, want 500", rec.Code)
	}

	// 9. Custom WithErrorHandler.
	customErrHandler := v.Middleware(inbound.WithErrorHandler(func(w http.ResponseWriter, _ *http.Request, err error) {
		if !errors.Is(err, inbound.ErrInvalidSignature) {
			t.Fatalf("unexpected error in custom handler: %v", err)
		}
		w.WriteHeader(http.StatusTeapot)
	}))(downstream)
	rec = httptest.NewRecorder()
	customErrHandler.ServeHTTP(rec, badSigReq)
	if rec.Code != http.StatusTeapot {
		t.Fatalf("custom error handler status=%d, want 418", rec.Code)
	}

	// 10. Context helper on empty/nil context.
	if _, ok := inbound.VerifiedEventFromContext(context.Background()); ok {
		t.Fatalf("expected false from empty context")
	}
	var nilCtx context.Context
	if _, ok := inbound.VerifiedEventFromContext(nilCtx); ok {
		t.Fatalf("expected false from nil context")
	}
}

func TestMiddlewareReleasesDedupOn5xxAndPanic(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	clk := fixedClock{now: now}
	rawSecret := []byte("0123456789abcdef0123456789abcdef")
	whsec := "whsec_" + base64.StdEncoding.EncodeToString(rawSecret)
	dedup := inbound.NewMemoryDeduplicator(inbound.WithMemoryDedupClock(clk), inbound.WithMaxEntries(10))

	v, err := inbound.NewStandardWebhooks(
		[]string{whsec},
		inbound.WithClock(clk),
		inbound.WithDeduplicator(dedup),
	)
	if err != nil {
		t.Fatalf("NewStandardWebhooks error: %v", err)
	}

	body := []byte(`{"id":"evt_retry"}`)
	newSignedReq := func(id string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/hook", bytes.NewReader(body))
		r.Header.Set("webhook-id", id)
		r.Header.Set("webhook-timestamp", fmt.Sprintf("%d", now.Unix()))
		r.Header.Set("webhook-signature", signStandard(rawSecret, id, now.Unix(), body))
		return r
	}

	// 5xx releases dedup marker so retry succeeds.
	calls := 0
	h500 := v.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		if calls == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	rec1 := httptest.NewRecorder()
	h500.ServeHTTP(rec1, newSignedReq("evt_500_release"))
	if rec1.Code != http.StatusInternalServerError || calls != 1 {
		t.Fatalf("first call expected 500, got %d (calls=%d)", rec1.Code, calls)
	}
	rec2 := httptest.NewRecorder()
	h500.ServeHTTP(rec2, newSignedReq("evt_500_release"))
	if rec2.Code != http.StatusOK || calls != 2 {
		t.Fatalf("retry after 500 expected 200 and calls=2, got status=%d calls=%d", rec2.Code, calls)
	}

	// Panic releases dedup marker and re-panics.
	panicCalls := 0
	hPanic := v.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		panicCalls++
		if panicCalls == 1 {
			panic("boom")
		}
		w.WriteHeader(http.StatusOK)
	}))
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		hPanic.ServeHTTP(httptest.NewRecorder(), newSignedReq("evt_panic_release"))
	}()
	if recovered != "boom" {
		t.Fatalf("expected re-panic 'boom', got %v", recovered)
	}
	rec3 := httptest.NewRecorder()
	hPanic.ServeHTTP(rec3, newSignedReq("evt_panic_release"))
	if rec3.Code != http.StatusOK || panicCalls != 2 {
		t.Fatalf("retry after panic expected 200 and panicCalls=2, got status=%d panicCalls=%d", rec3.Code, panicCalls)
	}

	// Informational 1xx header followed by 500 must still release dedup marker.
	infoCalls := 0
	hInfo := v.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		infoCalls++
		w.WriteHeader(http.StatusEarlyHints)
		if infoCalls == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	recInfo1 := httptest.NewRecorder()
	hInfo.ServeHTTP(recInfo1, newSignedReq("evt_103_then_500"))
	if infoCalls != 1 {
		t.Fatalf("first 103->500 call expected infoCalls=1, got %d", infoCalls)
	}
	recInfo2 := httptest.NewRecorder()
	hInfo.ServeHTTP(recInfo2, newSignedReq("evt_103_then_500"))
	if infoCalls != 2 {
		t.Fatalf("retry after 103->500 expected dedup release and infoCalls=2, got %d", infoCalls)
	}
}
