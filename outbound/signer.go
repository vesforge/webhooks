package outbound

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/vesforge/webhooks/core"
)

const whsecPrefix = "whsec_"

var (
	// ErrMissingDeliveryID indicates signing was attempted with an empty delivery ID.
	ErrMissingDeliveryID = errors.New("outbound: delivery id is required for signing")
	// ErrInvalidSecret indicates a signing secret is empty or has invalid whsec_ base64 encoding.
	ErrInvalidSecret = errors.New("outbound: invalid or empty webhook signing secret")
)

// SignStandardWebhooks produces Standard Webhooks v1 headers (webhook-id,
// webhook-timestamp, webhook-signature) signed with every supplied secret.
// Secrets prefixed with "whsec_" are base64-decoded; all other non-empty
// secrets are used as raw UTF-8 bytes.
func SignStandardWebhooks(id string, timestamp time.Time, payload []byte, secrets ...string) (http.Header, error) {
	if id == "" {
		return nil, ErrMissingDeliveryID
	}
	if len(secrets) == 0 {
		return nil, ErrInvalidSecret
	}

	ts := strconv.FormatInt(timestamp.UTC().Unix(), 10)
	signedPrefix := id + "." + ts + "."

	sigs := make([]string, 0, len(secrets))
	seen := make(map[string]struct{}, len(secrets))

	for _, rawSecret := range secrets {
		key, err := decodeSigningSecret(rawSecret)
		if err != nil {
			return nil, err
		}

		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write([]byte(signedPrefix))
		_, _ = mac.Write(payload)
		sig := "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
		if _, exists := seen[sig]; !exists {
			seen[sig] = struct{}{}
			sigs = append(sigs, sig)
		}
	}

	headers := make(http.Header, 3)
	headers.Set("webhook-id", id)
	headers.Set("webhook-timestamp", ts)
	headers.Set("webhook-signature", strings.Join(sigs, " "))
	return headers, nil
}

// ActiveSecretsForEndpoint returns the active signing secrets for ep at time now,
// including PreviousSecret while it has not expired.
func ActiveSecretsForEndpoint(ep core.Endpoint, now time.Time) []string {
	var secrets []string
	if ep.Secret != "" {
		secrets = append(secrets, ep.Secret)
	}
	if ep.PreviousSecret != "" && (ep.PreviousSecretExpiresAt == nil || ep.PreviousSecretExpiresAt.After(now)) {
		secrets = append(secrets, ep.PreviousSecret)
	}
	return secrets
}

func decodeSigningSecret(raw string) ([]byte, error) {
	if raw == "" {
		return nil, ErrInvalidSecret
	}
	if !strings.HasPrefix(raw, whsecPrefix) {
		return []byte(raw), nil
	}

	encoded := strings.TrimPrefix(raw, whsecPrefix)
	if encoded == "" {
		return nil, ErrInvalidSecret
	}

	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidSecret, err)
		}
	}
	if len(decoded) == 0 {
		return nil, ErrInvalidSecret
	}
	return decoded, nil
}
