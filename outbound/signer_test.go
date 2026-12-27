package outbound

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/vesforge/webhooks/core"
)

func TestSignStandardWebhooks(t *testing.T) {
	rawKey := []byte("super-secret-signing-key-32bytes")
	whsecPadded := "whsec_" + base64.StdEncoding.EncodeToString(rawKey)
	whsecUnpadded := "whsec_" + base64.RawStdEncoding.EncodeToString(rawKey)
	ts := time.Unix(1735689600, 0).UTC()
	payload := []byte(`{"event":"order.paid"}`)

	hdr, err := SignStandardWebhooks("msg_123", ts, payload, whsecPadded)
	if err != nil {
		t.Fatalf("SignStandardWebhooks err = %v", err)
	}
	if got := hdr.Get("webhook-id"); got != "msg_123" {
		t.Fatalf("webhook-id = %q, want msg_123", got)
	}
	if got := hdr.Get("webhook-timestamp"); got != "1735689600" {
		t.Fatalf("webhook-timestamp = %q, want 1735689600", got)
	}

	mac := hmac.New(sha256.New, rawKey)
	mac.Write([]byte("msg_123.1735689600."))
	mac.Write(payload)
	wantSig := "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if got := hdr.Get("webhook-signature"); got != wantSig {
		t.Fatalf("webhook-signature = %q, want %q", got, wantSig)
	}

	// Unpadded whsec_ should produce the exact same signature and dedupe with padded.
	hdrDualSame, err := SignStandardWebhooks("msg_123", ts, payload, whsecPadded, whsecUnpadded)
	if err != nil {
		t.Fatalf("SignStandardWebhooks dual same err = %v", err)
	}
	if got := hdrDualSame.Get("webhook-signature"); got != wantSig {
		t.Fatalf("deduped webhook-signature = %q, want %q", got, wantSig)
	}

	// Dual signing with two distinct secrets emits space-separated v1 signatures.
	rawKey2 := []byte("previous-rotated-key")
	hdrDual, err := SignStandardWebhooks("msg_123", ts, payload, whsecPadded, "whsec_"+base64.StdEncoding.EncodeToString(rawKey2))
	if err != nil {
		t.Fatalf("SignStandardWebhooks dual err = %v", err)
	}
	parts := strings.Fields(hdrDual.Get("webhook-signature"))
	if len(parts) != 2 {
		t.Fatalf("dual signature parts = %d (%q), want 2", len(parts), hdrDual.Get("webhook-signature"))
	}
	if parts[0] != wantSig {
		t.Fatalf("first signature = %q, want %q", parts[0], wantSig)
	}

	// Base64 secret without whsec_ prefix is still base64-decoded per Standard Webhooks v1.
	b64NoPrefix := base64.StdEncoding.EncodeToString(rawKey)
	hdrNoPrefix, err := SignStandardWebhooks("msg_123", ts, payload, b64NoPrefix)
	if err != nil {
		t.Fatalf("SignStandardWebhooks unprefixed base64 err = %v", err)
	}
	if got := hdrNoPrefix.Get("webhook-signature"); got != wantSig {
		t.Fatalf("unprefixed base64 webhook-signature = %q, want %q", got, wantSig)
	}
}

func TestSignStandardWebhooks_Errors(t *testing.T) {
	ts := time.Unix(1735689600, 0).UTC()
	if _, err := SignStandardWebhooks("", ts, []byte("{}"), "YQ=="); !errors.Is(err, ErrMissingDeliveryID) {
		t.Fatalf("empty id err = %v, want ErrMissingDeliveryID", err)
	}
	if _, err := SignStandardWebhooks("msg_1", time.Time{}, []byte("{}"), "YQ=="); !errors.Is(err, ErrInvalidTimestamp) {
		t.Fatalf("zero timestamp err = %v, want ErrInvalidTimestamp", err)
	}
	if _, err := SignStandardWebhooks("msg_1", ts, []byte("{}")); !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("no secrets err = %v, want ErrInvalidSecret", err)
	}
	if _, err := SignStandardWebhooks("msg_1", ts, []byte("{}"), ""); !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("empty secret err = %v, want ErrInvalidSecret", err)
	}
	if _, err := SignStandardWebhooks("msg_1", ts, []byte("{}"), "whsec_"); !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("empty whsec_ err = %v, want ErrInvalidSecret", err)
	}
	if _, err := SignStandardWebhooks("msg_1", ts, []byte("{}"), "whsec_!!!not-base64!!!"); !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("bad base64 whsec_ err = %v, want ErrInvalidSecret", err)
	}
	if _, err := SignStandardWebhooks("msg_1", ts, []byte("{}"), "!!!not-base64!!!"); !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("bad unprefixed base64 err = %v, want ErrInvalidSecret", err)
	}
}

func TestActiveSecretsForEndpoint(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	future := now.Add(10 * time.Minute)
	past := now.Add(-1 * time.Minute)
	exact := now

	epNoPrev := core.Endpoint{Secret: "whsec_cur"}
	if got := ActiveSecretsForEndpoint(epNoPrev, now); len(got) != 1 || got[0] != "whsec_cur" {
		t.Fatalf("no prev secrets = %v, want [whsec_cur]", got)
	}

	epNilExpiry := core.Endpoint{Secret: "whsec_cur", PreviousSecret: "whsec_old"}
	if got := ActiveSecretsForEndpoint(epNilExpiry, now); len(got) != 2 || got[1] != "whsec_old" {
		t.Fatalf("nil expiry secrets = %v, want 2 secrets", got)
	}

	epFuture := core.Endpoint{Secret: "whsec_cur", PreviousSecret: "whsec_old", PreviousSecretExpiresAt: &future}
	if got := ActiveSecretsForEndpoint(epFuture, now); len(got) != 2 {
		t.Fatalf("future expiry secrets = %v, want 2 secrets", got)
	}

	epExpired := core.Endpoint{Secret: "whsec_cur", PreviousSecret: "whsec_old", PreviousSecretExpiresAt: &past}
	if got := ActiveSecretsForEndpoint(epExpired, now); len(got) != 1 || got[0] != "whsec_cur" {
		t.Fatalf("expired prev secrets = %v, want [whsec_cur]", got)
	}

	epExact := core.Endpoint{Secret: "whsec_cur", PreviousSecret: "whsec_old", PreviousSecretExpiresAt: &exact}
	if got := ActiveSecretsForEndpoint(epExact, now); len(got) != 1 || got[0] != "whsec_cur" {
		t.Fatalf("exact expiry secrets = %v, want [whsec_cur]", got)
	}
}
