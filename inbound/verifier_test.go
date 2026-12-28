package inbound_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vesforge/webhooks/core"
	"github.com/vesforge/webhooks/inbound"
)

type fixedClock struct {
	now time.Time
}

func (c fixedClock) Now() time.Time {
	return c.now
}

type spyDeduplicator struct {
	mu      sync.Mutex
	calls   int
	sources []string
	ids     []string
	ttls    []time.Duration
	allow   bool
	err     error
}

func (s *spyDeduplicator) RecordIfAbsent(_ context.Context, source, eventID string, receivedAt, expiresAt time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	s.sources = append(s.sources, source)
	s.ids = append(s.ids, eventID)
	s.ttls = append(s.ttls, expiresAt.Sub(receivedAt))
	if s.err != nil {
		return false, s.err
	}
	return s.allow, nil
}

func (s *spyDeduplicator) Delete(_ context.Context, source, eventID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sources = append(s.sources, "DELETE:"+source)
	s.ids = append(s.ids, eventID)
	return nil
}

func (s *spyDeduplicator) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func signStandard(secret []byte, id string, ts int64, body []byte) string {
	payload := fmt.Sprintf("%s.%d.%s", id, ts, body)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(payload))
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func signStripe(secret string, ts int64, body []byte) string {
	payload := fmt.Sprintf("%d.%s", ts, body)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

func signGitHub(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func signShopify(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func TestStandardWebhooksVerificationAndRotation(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	clk := fixedClock{now: now}

	rawSecretOld := []byte("0123456789abcdef0123456789abcdef")
	rawSecretNew := []byte("fedcba9876543210fedcba9876543210")
	whsecOld := "whsec_" + base64.StdEncoding.EncodeToString(rawSecretOld)
	whsecNewUnpadded := "whsec_" + base64.RawStdEncoding.EncodeToString(rawSecretNew)

	v, err := inbound.NewStandardWebhooks([]string{whsecNewUnpadded, whsecOld}, inbound.WithClock(clk))
	if err != nil {
		t.Fatalf("NewStandardWebhooks error: %v", err)
	}

	body := []byte(`{"type":"order.paid","amount":4200}`)
	ts := now.Add(-2 * time.Minute).Unix()
	sigOld := signStandard(rawSecretOld, "msg_123", ts, body)

	headers := http.Header{}
	headers.Set("webhook-id", "msg_123")
	headers.Set("webhook-timestamp", fmt.Sprintf("%d", ts))
	headers.Set("webhook-signature", "v2,ignored v1,invalid_sig "+sigOld)

	ev, err := v.Verify(context.Background(), headers, body)
	if err != nil {
		t.Fatalf("Verify valid rotated standard webhook error: %v", err)
	}
	if ev.ID != "msg_123" || ev.Timestamp.Unix() != ts || string(ev.Body) != string(body) {
		t.Fatalf("unexpected VerifiedEvent: %+v", ev)
	}

	// Standard Webhooks v1 ALWAYS base64-decodes the secret even without the whsec_ prefix.
	rawNoPrefix := []byte("unprefixed-base64-secret-key")
	b64NoPrefix := base64.StdEncoding.EncodeToString(rawNoPrefix)
	vNoPrefix, err := inbound.NewStandardWebhooks([]string{b64NoPrefix}, inbound.WithClock(clk))
	if err != nil {
		t.Fatalf("NewStandardWebhooks base64 without prefix error: %v", err)
	}
	hNoPrefix := http.Header{}
	hNoPrefix.Set("webhook-id", "msg_raw")
	hNoPrefix.Set("webhook-timestamp", fmt.Sprintf("%d", now.Unix()))
	hNoPrefix.Set("webhook-signature", signStandard(rawNoPrefix, "msg_raw", now.Unix(), body))
	if _, err := vNoPrefix.Verify(context.Background(), hNoPrefix, body); err != nil {
		t.Fatalf("Verify base64 secret without whsec_ prefix error: %v", err)
	}

	// Non-base64 secret without whsec_ prefix must be rejected.
	if _, err := inbound.NewStandardWebhooks([]string{"plain-utf8-secret!"}); !errors.Is(err, inbound.ErrInvalidSecret) {
		t.Fatalf("expected ErrInvalidSecret for non-base64 Standard Webhooks secret, got %v", err)
	}

	// Tolerance checks (past & future) and WithDisableTimestampCheck.
	expiredHeaders := headers.Clone()
	expiredHeaders.Set("webhook-timestamp", fmt.Sprintf("%d", now.Add(-6*time.Minute).Unix()))
	if _, err := v.Verify(context.Background(), expiredHeaders, body); !errors.Is(err, inbound.ErrTimestampExpired) {
		t.Fatalf("expected ErrTimestampExpired for old timestamp, got %v", err)
	}

	futureHeaders := headers.Clone()
	futureHeaders.Set("webhook-timestamp", fmt.Sprintf("%d", now.Add(6*time.Minute).Unix()))
	if _, err := v.Verify(context.Background(), futureHeaders, body); !errors.Is(err, inbound.ErrTimestampExpired) {
		t.Fatalf("expected ErrTimestampExpired for future timestamp, got %v", err)
	}

	vNoTS, err := inbound.NewStandardWebhooks([]string{whsecOld}, inbound.WithClock(clk), inbound.WithDisableTimestampCheck())
	if err != nil {
		t.Fatalf("NewStandardWebhooks WithDisableTimestampCheck error: %v", err)
	}
	oldTS := now.Add(-24 * time.Hour).Unix()
	noTSHeaders := http.Header{}
	noTSHeaders.Set("webhook-id", "msg_old")
	noTSHeaders.Set("webhook-timestamp", fmt.Sprintf("%d", oldTS))
	noTSHeaders.Set("webhook-signature", signStandard(rawSecretOld, "msg_old", oldTS, body))
	if _, err := vNoTS.Verify(context.Background(), noTSHeaders, body); err != nil {
		t.Fatalf("expected verification to succeed with timestamp check disabled, got %v", err)
	}

	// Error cases.
	missingID := headers.Clone()
	missingID.Del("webhook-id")
	if _, err := v.Verify(context.Background(), missingID, body); !errors.Is(err, inbound.ErrMissingWebhookID) {
		t.Fatalf("expected ErrMissingWebhookID, got %v", err)
	}

	missingTS := headers.Clone()
	missingTS.Del("webhook-timestamp")
	if _, err := v.Verify(context.Background(), missingTS, body); !errors.Is(err, inbound.ErrMissingTimestamp) {
		t.Fatalf("expected ErrMissingTimestamp, got %v", err)
	}

	badTS := headers.Clone()
	badTS.Set("webhook-timestamp", "not-an-int")
	if _, err := v.Verify(context.Background(), badTS, body); !errors.Is(err, inbound.ErrInvalidTimestamp) {
		t.Fatalf("expected ErrInvalidTimestamp, got %v", err)
	}

	missingSig := headers.Clone()
	missingSig.Del("webhook-signature")
	if _, err := v.Verify(context.Background(), missingSig, body); !errors.Is(err, inbound.ErrMissingSignature) {
		t.Fatalf("expected ErrMissingSignature, got %v", err)
	}

	badSig := headers.Clone()
	badSig.Set("webhook-signature", "v1,AAAA")
	if _, err := v.Verify(context.Background(), badSig, body); !errors.Is(err, inbound.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature, got %v", err)
	}
}

func TestSecretValidationAndUnsupportedScheme(t *testing.T) {
	badSecrets := [][]string{
		nil,
		{},
		{""},
		{"whsec_"},
		{"whsec_!!!not_base64!!!"},
	}
	for _, secrets := range badSecrets {
		if _, err := inbound.NewStandardWebhooks(secrets); !errors.Is(err, inbound.ErrInvalidSecret) {
			t.Fatalf("NewStandardWebhooks(%v) = %v, want ErrInvalidSecret", secrets, err)
		}
	}

	if _, err := inbound.NewVerifier(inbound.Scheme("unknown"), []string{"secret"}); !errors.Is(err, inbound.ErrUnsupportedScheme) {
		t.Fatalf("expected ErrUnsupportedScheme, got %v", err)
	}
}

func TestStripeUsesLiteralWhsecSecretWithoutBase64Decoding(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	clk := fixedClock{now: now}

	// Suffix is valid base64 ("YWJjZGVmZ2g=" -> "abcdefgh"), so base64-decoding it
	// would produce completely different HMAC bytes. Stripe MUST use the literal UTF-8 bytes.
	stripeSecret := "whsec_YWJjZGVmZ2g="
	rotatedSecret := "whsec_test_rotated_secret"

	v, err := inbound.NewStripe([]string{rotatedSecret, stripeSecret}, inbound.WithClock(clk))
	if err != nil {
		t.Fatalf("NewStripe error: %v", err)
	}

	body := []byte(`{"id":"evt_stripe_1","type":"payment_intent.succeeded"}`)
	ts := now.Unix()
	goodSig := signStripe(stripeSecret, ts, body)

	headers := http.Header{}
	headers.Set("Stripe-Signature", fmt.Sprintf("t=%d,v1=deadbeef,v1=%s", ts, goodSig))

	ev, err := v.Verify(context.Background(), headers, body)
	if err != nil {
		t.Fatalf("Stripe Verify with literal whsec_ secret failed: %v", err)
	}
	if ev.ID != "" {
		t.Fatalf("expected empty default Stripe event ID, got %q", ev.ID)
	}

	// Verify signing with base64-decoded bytes fails under Stripe.
	decodedBytes, _ := base64.StdEncoding.DecodeString("YWJjZGVmZ2g=")
	mac := hmac.New(sha256.New, decodedBytes)
	_, _ = fmt.Fprintf(mac, "%d.%s", ts, body)
	wrongSig := hex.EncodeToString(mac.Sum(nil))
	wrongHeaders := http.Header{}
	wrongHeaders.Set("Stripe-Signature", fmt.Sprintf("t=%d,v1=%s", ts, wrongSig))
	if _, err := v.Verify(context.Background(), wrongHeaders, body); !errors.Is(err, inbound.ErrInvalidSignature) {
		t.Fatalf("expected base64-decoded Stripe signature to fail, got %v", err)
	}

	// Custom ID extractor & tolerance.
	vWithID, err := inbound.NewStripe([]string{stripeSecret},
		inbound.WithClock(clk),
		inbound.WithTolerance(time.Minute),
		inbound.WithIDExtractor(inbound.StripeJSONIDExtractor),
	)
	if err != nil {
		t.Fatalf("NewStripe error: %v", err)
	}
	ev, err = vWithID.Verify(context.Background(), headers, body)
	if err != nil || ev.ID != "evt_stripe_1" {
		t.Fatalf("expected extracted Stripe ID evt_stripe_1, got (%+v, %v)", ev, err)
	}

	// Fail-fast: Stripe with deduplicator but no IDHeader/IDExtractor is rejected.
	dedup := inbound.NewMemoryDeduplicator(inbound.WithMemoryDedupClock(clk))
	if _, err := inbound.NewStripe([]string{stripeSecret}, inbound.WithDeduplicator(dedup)); !errors.Is(err, inbound.ErrMissingWebhookID) {
		t.Fatalf("expected ErrMissingWebhookID fail-fast for Stripe dedup without extractor, got %v", err)
	}
	// Stripe with dedup and StripeJSONIDExtractor returns ErrMissingWebhookID on body missing "id".
	vStripeDedup, err := inbound.NewStripe([]string{stripeSecret},
		inbound.WithClock(clk),
		inbound.WithIDExtractor(inbound.StripeJSONIDExtractor),
		inbound.WithDeduplicator(dedup),
	)
	if err != nil {
		t.Fatalf("NewStripe with StripeJSONIDExtractor error: %v", err)
	}
	noIDBody := []byte(`{"type":"ping"}`)
	noIDHdr := http.Header{}
	noIDHdr.Set("Stripe-Signature", fmt.Sprintf("t=%d,v1=%s", ts, signStripe(stripeSecret, ts, noIDBody)))
	if _, err := vStripeDedup.Verify(context.Background(), noIDHdr, noIDBody); !errors.Is(err, inbound.ErrMissingWebhookID) {
		t.Fatalf("expected ErrMissingWebhookID when JSON body lacks id, got %v", err)
	}

	expired := http.Header{}
	expired.Set("Stripe-Signature", fmt.Sprintf("t=%d,v1=%s", now.Add(-2*time.Minute).Unix(), goodSig))
	if _, err := vWithID.Verify(context.Background(), expired, body); !errors.Is(err, inbound.ErrTimestampExpired) {
		t.Fatalf("expected ErrTimestampExpired, got %v", err)
	}
}

func TestGitHubAndShopifyVerification(t *testing.T) {
	body := []byte(`{"action":"opened"}`)

	// GitHub with multi-secret rotation.
	gh, err := inbound.NewGitHub([]string{"gh_new", "gh_old"})
	if err != nil {
		t.Fatalf("NewGitHub error: %v", err)
	}
	ghHeaders := http.Header{}
	ghHeaders.Set("X-Hub-Signature-256", signGitHub("gh_old", body))
	ghHeaders.Set("X-GitHub-Delivery", "deliv-123")
	ev, err := gh.Verify(context.Background(), ghHeaders, body)
	if err != nil {
		t.Fatalf("GitHub Verify error: %v", err)
	}
	if ev.ID != "deliv-123" {
		t.Fatalf("expected GitHub delivery ID deliv-123, got %q", ev.ID)
	}

	ghBadPrefix := http.Header{}
	ghBadPrefix.Set("X-Hub-Signature-256", "sha1=abcd")
	if _, err := gh.Verify(context.Background(), ghBadPrefix, body); !errors.Is(err, inbound.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for bad GitHub prefix, got %v", err)
	}

	// Shopify with literal whsec_ secret (must NOT base64-decode).
	shopifySecret := "whsec_c2hvcGlmeV9zZWNyZXQ="
	sh, err := inbound.NewShopify([]string{shopifySecret})
	if err != nil {
		t.Fatalf("NewShopify error: %v", err)
	}
	shHeaders := http.Header{}
	shHeaders.Set("X-Shopify-Hmac-Sha256", signShopify(shopifySecret, body))
	shHeaders.Set("X-Shopify-Webhook-Id", "shop-456")
	ev, err = sh.Verify(context.Background(), shHeaders, body)
	if err != nil {
		t.Fatalf("Shopify Verify error: %v", err)
	}
	if ev.ID != "shop-456" {
		t.Fatalf("expected Shopify webhook ID shop-456, got %q", ev.ID)
	}
}

func TestGenericHMACVerification(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	clk := fixedClock{now: now}
	body := []byte(`{"event":"ping"}`)
	secret := "whsec_hmac_literal_secret"

	// Invalid HMACConfig cases.
	badConfigs := []inbound.HMACConfig{
		{},
		{HeaderName: "X-Sig", Hash: "md5"},
		{HeaderName: "X-Sig", Encoding: "rot13"},
		{HeaderName: "X-Sig", TimestampFormat: "rfc3339"},
		{HeaderName: "X-Sig", SignedTemplate: "unknown"},
		{HeaderName: "X-Sig", SignedTemplate: "timestamp.body"},
	}
	for _, cfg := range badConfigs {
		if _, err := inbound.NewHMAC(cfg, []string{secret}); !errors.Is(err, inbound.ErrInvalidHMACConfig) {
			t.Fatalf("NewHMAC(%+v) = %v, want ErrInvalidHMACConfig", cfg, err)
		}
	}

	// SHA-512 + Base64 + TimestampHeader + timestamp.body + IDHeader.
	cfg := inbound.HMACConfig{
		HeaderName:      "X-Custom-Sig",
		Hash:            inbound.HashSHA512,
		Encoding:        inbound.EncodingBase64,
		Prefix:          "v2=",
		IDHeader:        "X-Custom-Id",
		TimestampHeader: "X-Custom-Ts",
		TimestampFormat: "unix",
		SignedTemplate:  "timestamp.body",
	}
	v, err := inbound.NewHMAC(cfg, []string{secret}, inbound.WithClock(clk), inbound.WithTolerance(2*time.Minute))
	if err != nil {
		t.Fatalf("NewHMAC error: %v", err)
	}

	ts := now.Unix()
	mac := hmac.New(sha512.New, []byte(secret))
	_, _ = fmt.Fprintf(mac, "%d.%s", ts, body)
	sig := "v2=" + base64.StdEncoding.EncodeToString(mac.Sum(nil))

	headers := http.Header{}
	headers.Set("X-Custom-Sig", sig)
	headers.Set("X-Custom-Ts", fmt.Sprintf("%d", ts))
	headers.Set("X-Custom-Id", "hmac-evt-1")

	ev, err := v.Verify(context.Background(), headers, body)
	if err != nil {
		t.Fatalf("HMAC Verify error: %v", err)
	}
	if ev.ID != "hmac-evt-1" || ev.Timestamp.Unix() != ts {
		t.Fatalf("unexpected HMAC VerifiedEvent: %+v", ev)
	}

	// Expired timestamp fails.
	expired := headers.Clone()
	expired.Set("X-Custom-Ts", fmt.Sprintf("%d", now.Add(-5*time.Minute).Unix()))
	if _, err := v.Verify(context.Background(), expired, body); !errors.Is(err, inbound.ErrTimestampExpired) {
		t.Fatalf("expected ErrTimestampExpired, got %v", err)
	}

	// Also construct via NewVerifier + WithHMACConfig + WithIDHeader override.
	v2, err := inbound.NewVerifier(inbound.SchemeHMAC, []string{secret},
		inbound.WithHMACConfig(inbound.HMACConfig{HeaderName: "X-Simple-Sig"}),
		inbound.WithIDHeader("X-Override-Id"),
	)
	if err != nil {
		t.Fatalf("NewVerifier(SchemeHMAC) error: %v", err)
	}
	mac256 := hmac.New(sha256.New, []byte(secret))
	mac256.Write(body)
	h2 := http.Header{}
	h2.Set("X-Simple-Sig", hex.EncodeToString(mac256.Sum(nil)))
	h2.Set("X-Override-Id", "override-1")
	ev2, err := v2.Verify(context.Background(), h2, body)
	if err != nil || ev2.ID != "override-1" {
		t.Fatalf("expected override-1, got (%+v, %v)", ev2, err)
	}
}

func TestDeduplicatorRunsOnlyAfterSignatureAndTimestampPass(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	clk := fixedClock{now: now}
	rawSecret := []byte("0123456789abcdef0123456789abcdef")
	whsec := "whsec_" + base64.StdEncoding.EncodeToString(rawSecret)
	body := []byte(`{"ok":true}`)

	spy := &spyDeduplicator{allow: true}
	v, err := inbound.NewStandardWebhooks(
		[]string{whsec},
		inbound.WithClock(clk),
		inbound.WithDeduplicator(spy),
	)
	if err != nil {
		t.Fatalf("NewStandardWebhooks error: %v", err)
	}

	// 1. Invalid signature must NOT touch Deduplicator.
	badSig := http.Header{}
	badSig.Set("webhook-id", "msg_unauth")
	badSig.Set("webhook-timestamp", fmt.Sprintf("%d", now.Unix()))
	badSig.Set("webhook-signature", "v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	if _, err := v.Verify(context.Background(), badSig, body); !errors.Is(err, inbound.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature, got %v", err)
	}
	if spy.callCount() != 0 {
		t.Fatalf("Deduplicator was called %d times on invalid signature; want 0", spy.callCount())
	}

	// 2. Expired timestamp with valid signature must NOT touch Deduplicator.
	expiredTS := now.Add(-10 * time.Minute).Unix()
	expiredHeaders := http.Header{}
	expiredHeaders.Set("webhook-id", "msg_expired")
	expiredHeaders.Set("webhook-timestamp", fmt.Sprintf("%d", expiredTS))
	expiredHeaders.Set("webhook-signature", signStandard(rawSecret, "msg_expired", expiredTS, body))
	if _, err := v.Verify(context.Background(), expiredHeaders, body); !errors.Is(err, inbound.ErrTimestampExpired) {
		t.Fatalf("expected ErrTimestampExpired, got %v", err)
	}
	if spy.callCount() != 0 {
		t.Fatalf("Deduplicator was called %d times on expired timestamp; want 0", spy.callCount())
	}

	// 3. Valid signature & timestamp calls Deduplicator with defaults (source="standard", ttl=24h).
	goodHeaders := http.Header{}
	goodHeaders.Set("webhook-id", "msg_good")
	goodHeaders.Set("webhook-timestamp", fmt.Sprintf("%d", now.Unix()))
	goodHeaders.Set("webhook-signature", signStandard(rawSecret, "msg_good", now.Unix(), body))
	if _, err := v.Verify(context.Background(), goodHeaders, body); err != nil {
		t.Fatalf("expected valid webhook to pass, got %v", err)
	}
	if spy.callCount() != 1 || spy.sources[0] != "standard" || spy.ids[0] != "msg_good" || spy.ttls[0] != 24*time.Hour {
		t.Fatalf("unexpected dedup call: count=%d sources=%v ids=%v ttls=%v", spy.callCount(), spy.sources, spy.ids, spy.ttls)
	}
}

func TestMemoryAndStoreDeduplicatorTTLExpiryAndConcurrency(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	current := now
	clk := funcClock(func() time.Time { return current })

	memDedup := inbound.NewMemoryDeduplicator(inbound.WithMemoryDedupClock(clk))
	v, err := inbound.NewGitHub(
		[]string{"gh_secret"},
		inbound.WithClock(clk),
		inbound.WithDeduplicator(memDedup, inbound.WithDedupSource("custom-gh"), inbound.WithDedupTTL(time.Minute)),
	)
	if err != nil {
		t.Fatalf("NewGitHub error: %v", err)
	}

	body := []byte(`{"id":1}`)
	headers := http.Header{}
	headers.Set("X-Hub-Signature-256", signGitHub("gh_secret", body))
	headers.Set("X-GitHub-Delivery", "gh-1")

	if _, err := v.Verify(context.Background(), headers, body); err != nil {
		t.Fatalf("first delivery failed: %v", err)
	}
	if _, err := v.Verify(context.Background(), headers, body); !errors.Is(err, inbound.ErrDuplicateWebhook) {
		t.Fatalf("expected ErrDuplicateWebhook on immediate replay, got %v", err)
	}

	// Advance past TTL -> marker expires and delivery succeeds again.
	current = current.Add(time.Minute)
	if _, err := v.Verify(context.Background(), headers, body); err != nil {
		t.Fatalf("expected delivery after TTL expiry to succeed, got %v", err)
	}

	// StoreDeduplicator tests.
	if _, err := inbound.NewStoreDeduplicator(nil); !errors.Is(err, core.ErrNilStore) {
		t.Fatalf("expected core.ErrNilStore, got %v", err)
	}
	store := core.NewMemoryStore()
	storeDedup, err := inbound.NewStoreDeduplicator(store)
	if err != nil {
		t.Fatalf("NewStoreDeduplicator error: %v", err)
	}

	var won atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, recErr := storeDedup.RecordIfAbsent(context.Background(), "github", "race-1", now, now.Add(time.Hour))
			if recErr != nil {
				t.Errorf("RecordIfAbsent error: %v", recErr)
				return
			}
			if ok {
				won.Add(1)
			}
		}()
	}
	wg.Wait()
	if won.Load() != 1 {
		t.Fatalf("expected 1 winner in StoreDeduplicator race, got %d", won.Load())
	}
}

func TestHMACRejectsTimestampHeaderWithoutSignedTemplate(t *testing.T) {
	_, err := inbound.NewHMAC(inbound.HMACConfig{
		HeaderName:      "X-Sig",
		TimestampHeader: "X-Ts",
	}, []string{"secret"})
	if !errors.Is(err, inbound.ErrInvalidHMACConfig) {
		t.Fatalf("expected ErrInvalidHMACConfig when TimestampHeader set without SignedTemplate, got %v", err)
	}
	if _, err := inbound.NewHMAC(inbound.HMACConfig{
		HeaderName:      "X-Sig",
		TimestampHeader: "   ",
	}, []string{"secret"}); !errors.Is(err, inbound.ErrInvalidHMACConfig) {
		t.Fatalf("expected ErrInvalidHMACConfig for whitespace-only TimestampHeader, got %v", err)
	}
}

type funcClock func() time.Time

func (f funcClock) Now() time.Time { return f() }
