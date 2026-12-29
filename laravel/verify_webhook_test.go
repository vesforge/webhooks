package webhooks

import (
	"strings"
	"testing"

	"github.com/vesforge/webhooks/inbound"
)

func TestNewVerifyWebhookSurfacesConfigErrorsEagerly(t *testing.T) {
	if _, err := NewVerifyWebhook(VerifyWebhook{}); err == nil {
		t.Fatal("expected error for missing secrets")
	}
	if _, err := NewVerifyWebhook(VerifyWebhook{Secrets: []string{"s"}, Scheme: inbound.SchemeHMAC}); err == nil {
		t.Fatal("expected error for HMAC scheme without HMACConfig")
	} else if !strings.Contains(err.Error(), "invalid VerifyWebhook configuration") {
		t.Fatalf("unexpected error: %v", err)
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
