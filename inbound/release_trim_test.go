package inbound_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/vesforge/webhooks/inbound"
)

type failingDeleteDedup struct {
	err error
}

func (failingDeleteDedup) RecordIfAbsent(context.Context, string, string, time.Time, time.Time) (bool, error) {
	return true, nil
}

func (d failingDeleteDedup) Delete(context.Context, string, string) error { return d.err }

func TestMiddlewareReportsReleaseDedupErrors(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	clk := fixedClock{now: now}
	rawSecret := []byte("0123456789abcdef0123456789abcdef")
	whsec := "whsec_" + base64.StdEncoding.EncodeToString(rawSecret)
	wantErr := errors.New("delete failed")
	v, err := inbound.NewStandardWebhooks([]string{whsec}, inbound.WithClock(clk), inbound.WithDeduplicator(failingDeleteDedup{err: wantErr}))
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{}`)
	req := httptest.NewRequest(http.MethodPost, "/hook", bytes.NewReader(body))
	req.Header.Set("webhook-id", "evt_rel")
	req.Header.Set("webhook-timestamp", fmt.Sprintf("%d", now.Unix()))
	req.Header.Set("webhook-signature", signStandard(rawSecret, "evt_rel", now.Unix(), body))

	var got error
	h := v.Middleware(inbound.WithReleaseErrorHandler(func(_ *http.Request, err error) { got = err }))(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	h.ServeHTTP(httptest.NewRecorder(), req)
	if !errors.Is(got, wantErr) {
		t.Fatalf("release error handler got %v, want %v", got, wantErr)
	}
}

func TestHMACConfigHeaderNamesAreTrimmed(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	body := []byte(`{"a":1}`)
	v, err := inbound.NewVerifier(inbound.SchemeHMAC, []string{string(secret)}, inbound.WithHMACConfig(inbound.HMACConfig{
		HeaderName: " X-Sig ",
		IDHeader:   " X-Id ",
	}))
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	req := httptest.NewRequest(http.MethodPost, "/hook", bytes.NewReader(body))
	req.Header.Set("X-Sig", hex.EncodeToString(mac.Sum(nil)))
	req.Header.Set("X-Id", "id-1")
	ev, err := v.VerifyRequest(nil, req)
	if err != nil {
		t.Fatalf("VerifyRequest: %v", err)
	}
	if ev.ID != "id-1" {
		t.Fatalf("ID = %q, want id-1", ev.ID)
	}
}

func TestInboundNULKeyReturnsBadRequestAndNilContextSafe(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	clk := fixedClock{now: now}
	secret := "whsec_stripe_nul_test"

	if _, err := inbound.NewStripe(
		[]string{secret},
		inbound.WithIDExtractor(inbound.StripeJSONIDExtractor),
		inbound.WithDeduplicator(inbound.NewMemoryDeduplicator(), inbound.WithDedupSource("bad\x00src")),
	); !errors.Is(err, inbound.ErrInvalidWebhookID) {
		t.Fatalf("NUL dedup source = %v, want ErrInvalidWebhookID", err)
	}

	v, err := inbound.NewStripe(
		[]string{secret},
		inbound.WithClock(clk),
		inbound.WithIDExtractor(inbound.StripeJSONIDExtractor),
		inbound.WithDeduplicator(inbound.NewMemoryDeduplicator(inbound.WithMemoryDedupClock(clk))),
	)
	if err != nil {
		t.Fatal(err)
	}

	body := []byte(`{"id":"evt\u00001"}`)
	ts := now.Unix()
	req := httptest.NewRequest(http.MethodPost, "/stripe", bytes.NewReader(body))
	req.Header.Set("Stripe-Signature", fmt.Sprintf("t=%d,v1=%s", ts, signStripe(secret, ts, body)))

	rec := httptest.NewRecorder()
	v.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("NUL webhook id status = %d, want 400", rec.Code)
	}

	ctx := inbound.WithVerifiedEvent(nil, inbound.VerifiedEvent{ID: "ev-nil"}) //nolint:staticcheck // intentionally test nil ctx guard
	if ev, ok := inbound.VerifiedEventFromContext(ctx); !ok || ev.ID != "ev-nil" {
		t.Fatalf("WithVerifiedEvent(nil) failed: ok=%v ev=%+v", ok, ev)
	}
}
