// Package inbound verifies inbound webhook signatures, replay windows, payload limits, and duplicates.
package inbound

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/vesforge/webhooks/core"
)

const (
	defaultTolerance    = 5 * time.Minute
	defaultMaxBodyBytes = int64(1 << 20)
)

// Sentinel errors returned by inbound webhook verification.
var (
	ErrInvalidSignature  = errors.New("inbound: invalid webhook signature")
	ErrMissingSignature  = errors.New("inbound: missing webhook signature header")
	ErrMissingTimestamp  = errors.New("inbound: missing webhook timestamp")
	ErrInvalidTimestamp  = errors.New("inbound: invalid webhook timestamp")
	ErrTimestampExpired  = errors.New("inbound: webhook timestamp outside tolerance window")
	ErrMissingWebhookID  = errors.New("inbound: missing webhook id")
	ErrInvalidWebhookID  = errors.New("inbound: invalid webhook id")
	ErrPayloadTooLarge   = errors.New("inbound: request body exceeds maximum size")
	ErrDuplicateWebhook  = errors.New("inbound: duplicate webhook delivery")
	ErrInvalidSecret     = errors.New("inbound: invalid or empty webhook secret")
	ErrUnsupportedScheme = errors.New("inbound: unsupported verification scheme")
	ErrInvalidHMACConfig = errors.New("inbound: invalid HMAC configuration")
)

// Scheme identifies a webhook signature verification protocol.
type Scheme string

const (
	// SchemeStandardWebhooks implements Standard Webhooks v1 verification.
	SchemeStandardWebhooks Scheme = "standard"
	// SchemeStripe implements Stripe Stripe-Signature verification.
	SchemeStripe Scheme = "stripe"
	// SchemeGitHub implements GitHub X-Hub-Signature-256 verification.
	SchemeGitHub Scheme = "github"
	// SchemeShopify implements Shopify X-Shopify-Hmac-Sha256 verification.
	SchemeShopify Scheme = "shopify"
	// SchemeHMAC implements configurable generic HMAC verification.
	SchemeHMAC Scheme = "hmac"
)

// HashAlg identifies the HMAC digest algorithm used by SchemeHMAC.
type HashAlg string

const (
	// HashSHA256 selects HMAC-SHA256.
	HashSHA256 HashAlg = "sha256"
	// HashSHA512 selects HMAC-SHA512.
	HashSHA512 HashAlg = "sha512"
)

// SigEncoding identifies the signature encoding used by SchemeHMAC.
type SigEncoding string

const (
	// EncodingHex selects lowercase/uppercase hex signature encoding.
	EncodingHex SigEncoding = "hex"
	// EncodingBase64 selects base64 signature encoding.
	EncodingBase64 SigEncoding = "base64"
)

// HMACConfig configures generic HMAC webhook verification.
type HMACConfig struct {
	HeaderName      string
	Hash            HashAlg
	Encoding        SigEncoding
	Prefix          string
	IDHeader        string
	TimestampHeader string
	TimestampFormat string
	SignedTemplate  string
}

// VerifiedEvent represents a cryptographically verified inbound webhook payload.
type VerifiedEvent struct {
	ID        string
	Timestamp time.Time
	Body      []byte
}

// Option configures a Verifier.
type Option func(*Verifier)

// WithTolerance sets the replay tolerance window for timestamped schemes (default 5m; <=0 keeps default).
func WithTolerance(d time.Duration) Option {
	return func(v *Verifier) {
		if d > 0 {
			v.tolerance = d
		}
	}
}

// WithDisableTimestampCheck disables replay timestamp tolerance validation.
func WithDisableTimestampCheck() Option {
	return func(v *Verifier) {
		v.disableTimestampCheck = true
	}
}

// WithClock sets the Clock used for timestamp tolerance and deduplication expiration checks.
func WithClock(clock core.Clock) Option {
	return func(v *Verifier) {
		if clock != nil {
			v.clock = clock
		}
	}
}

// WithMaxBodyBytes sets the maximum request body size accepted by VerifyRequest (default 1 MiB).
func WithMaxBodyBytes(n int64) Option {
	return func(v *Verifier) {
		if n > 0 {
			v.maxBodyBytes = n
		}
	}
}

// WithHMACConfig sets the HMACConfig used by SchemeHMAC.
func WithHMACConfig(cfg HMACConfig) Option {
	return func(v *Verifier) {
		v.hmacCfg = cfg
	}
}

// WithIDHeader sets a header name from which VerifiedEvent.ID is extracted.
func WithIDHeader(header string) Option {
	return func(v *Verifier) {
		v.idHeader = strings.TrimSpace(header)
	}
}

// WithIDExtractor sets a custom callback to extract VerifiedEvent.ID after signature verification.
func WithIDExtractor(fn func(headers http.Header, body []byte) string) Option {
	return func(v *Verifier) {
		v.idExtractor = fn
	}
}

// WithDeduplicator enables post-verification deduplication with optional source and TTL overrides.
func WithDeduplicator(d Deduplicator, opts ...DedupOption) Option {
	return func(v *Verifier) {
		v.deduplicator = d
		cfg := dedupConfig{
			ttl: defaultDedupTTL,
		}
		for _, opt := range opts {
			if opt != nil {
				opt(&cfg)
			}
		}
		v.dedupSource = cfg.source
		v.dedupTTL = cfg.ttl
	}
}

// Verifier verifies inbound webhook signatures, timestamps, payload sizes, and duplicates.
type Verifier struct {
	scheme                Scheme
	secrets               [][]byte
	hmacCfg               HMACConfig
	clock                 core.Clock
	tolerance             time.Duration
	disableTimestampCheck bool
	maxBodyBytes          int64
	idHeader              string
	idExtractor           func(headers http.Header, body []byte) string
	deduplicator          Deduplicator
	dedupSource           string
	dedupTTL              time.Duration
}

// StripeJSONIDExtractor extracts the top-level "id" string field from a Stripe webhook JSON body.
func StripeJSONIDExtractor(_ http.Header, body []byte) string {
	var envelope struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return ""
	}
	return envelope.ID
}

// NewVerifier constructs a Verifier for the given scheme and signing secrets.
func NewVerifier(scheme Scheme, secrets []string, opts ...Option) (*Verifier, error) {
	switch scheme {
	case SchemeStandardWebhooks, SchemeStripe, SchemeGitHub, SchemeShopify, SchemeHMAC:
	default:
		return nil, ErrUnsupportedScheme
	}

	v := &Verifier{
		scheme:       scheme,
		clock:        core.RealClock{},
		tolerance:    defaultTolerance,
		maxBodyBytes: defaultMaxBodyBytes,
		dedupTTL:     defaultDedupTTL,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(v)
		}
	}

	decodedSecrets, err := decodeSecrets(scheme, secrets)
	if err != nil {
		return nil, err
	}
	v.secrets = decodedSecrets

	if scheme == SchemeHMAC {
		normalized, err := normalizeAndValidateHMACConfig(v.hmacCfg)
		if err != nil {
			return nil, err
		}
		v.hmacCfg = normalized
	}

	if v.deduplicator != nil {
		if v.dedupSource == "" {
			v.dedupSource = string(v.scheme)
		}
		if len(v.dedupSource) > maxDedupSourceLen {
			return nil, fmt.Errorf("%w: dedup source exceeds %d bytes", ErrInvalidWebhookID, maxDedupSourceLen)
		}
		if strings.IndexByte(v.dedupSource, 0) >= 0 || !utf8.ValidString(v.dedupSource) {
			return nil, fmt.Errorf("%w: dedup source contains NUL or invalid UTF-8", ErrInvalidWebhookID)
		}
		if scheme == SchemeStripe && v.idHeader == "" && v.idExtractor == nil {
			return nil, fmt.Errorf("%w: deduplication for scheme %q requires WithIDHeader or WithIDExtractor", ErrMissingWebhookID, scheme)
		}
		if scheme == SchemeHMAC && v.hmacCfg.IDHeader == "" && v.idHeader == "" && v.idExtractor == nil {
			return nil, fmt.Errorf("%w: deduplication for scheme %q requires IDHeader or WithIDExtractor", ErrMissingWebhookID, scheme)
		}
	}

	return v, nil
}

// NewStandardWebhooks constructs a Standard Webhooks v1 verifier.
func NewStandardWebhooks(secrets []string, opts ...Option) (*Verifier, error) {
	return NewVerifier(SchemeStandardWebhooks, secrets, opts...)
}

// NewStripe constructs a Stripe webhook verifier.
func NewStripe(secrets []string, opts ...Option) (*Verifier, error) {
	return NewVerifier(SchemeStripe, secrets, opts...)
}

// NewGitHub constructs a GitHub webhook verifier.
func NewGitHub(secrets []string, opts ...Option) (*Verifier, error) {
	return NewVerifier(SchemeGitHub, secrets, opts...)
}

// NewShopify constructs a Shopify webhook verifier.
func NewShopify(secrets []string, opts ...Option) (*Verifier, error) {
	return NewVerifier(SchemeShopify, secrets, opts...)
}

// NewHMAC constructs a generic HMAC webhook verifier.
func NewHMAC(cfg HMACConfig, secrets []string, opts ...Option) (*Verifier, error) {
	allOpts := make([]Option, 0, len(opts)+1)
	allOpts = append(allOpts, WithHMACConfig(cfg))
	allOpts = append(allOpts, opts...)
	return NewVerifier(SchemeHMAC, secrets, allOpts...)
}

// Verify verifies headers and body, enforces replay tolerance, extracts the event ID,
// and records deduplication markers only after cryptographic verification succeeds.
func (v *Verifier) Verify(ctx context.Context, headers http.Header, body []byte) (VerifiedEvent, error) {
	if v == nil {
		return VerifiedEvent{}, ErrUnsupportedScheme
	}
	now := v.clock.Now().UTC()

	var (
		ts        time.Time
		defaultID string
		err       error
	)

	switch v.scheme {
	case SchemeStandardWebhooks:
		defaultID, ts, err = v.verifyStandardWebhooks(headers, body, now)
	case SchemeStripe:
		ts, err = v.verifyStripe(headers, body, now)
	case SchemeGitHub:
		defaultID, err = v.verifyGitHub(headers, body)
	case SchemeShopify:
		defaultID, err = v.verifyShopify(headers, body)
	case SchemeHMAC:
		defaultID, ts, err = v.verifyHMAC(headers, body, now)
	default:
		return VerifiedEvent{}, ErrUnsupportedScheme
	}
	if err != nil {
		return VerifiedEvent{}, err
	}

	id := defaultID
	if v.idExtractor != nil {
		id = v.idExtractor(headers, body)
	} else if v.idHeader != "" {
		id = getHeader(headers, v.idHeader)
	}

	// Post-auth deduplication: runs strictly after signature and timestamp checks succeed.
	if v.deduplicator != nil {
		if id == "" {
			return VerifiedEvent{}, ErrMissingWebhookID
		}
		source := v.dedupSource
		if source == "" {
			source = string(v.scheme)
		}
		if len(source) > maxDedupSourceLen {
			return VerifiedEvent{}, fmt.Errorf("%w: dedup source exceeds %d bytes", ErrInvalidWebhookID, maxDedupSourceLen)
		}
		if strings.IndexByte(source, 0) >= 0 || !utf8.ValidString(source) {
			return VerifiedEvent{}, fmt.Errorf("%w: dedup source contains NUL or invalid UTF-8", ErrInvalidWebhookID)
		}
		if len(id) > maxDedupEventIDLen {
			return VerifiedEvent{}, fmt.Errorf("%w: webhook id exceeds %d bytes", ErrInvalidWebhookID, maxDedupEventIDLen)
		}
		if strings.IndexByte(id, 0) >= 0 || !utf8.ValidString(id) {
			return VerifiedEvent{}, fmt.Errorf("%w: webhook id contains NUL or invalid UTF-8", ErrInvalidWebhookID)
		}
		ttl := v.dedupTTL
		if ttl <= 0 {
			ttl = defaultDedupTTL
		}
		recorded, dedupErr := v.deduplicator.RecordIfAbsent(ctx, source, id, now, now.Add(ttl))
		if dedupErr != nil {
			return VerifiedEvent{}, dedupErr
		}
		if !recorded {
			return VerifiedEvent{}, ErrDuplicateWebhook
		}
	}

	return VerifiedEvent{
		ID:        id,
		Timestamp: ts,
		Body:      bytes.Clone(body),
	}, nil
}

// ReleaseDedup removes the deduplication marker for eventID using a detached timeout context
// so transient downstream failures (5xx or panic) allow sender retries to be processed.
func (v *Verifier) ReleaseDedup(ctx context.Context, eventID string) error {
	if v == nil || v.deduplicator == nil || eventID == "" {
		return nil
	}
	source := v.dedupSource
	if source == "" {
		source = string(v.scheme)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dedupReleaseTimeout)
	defer cancel()
	return v.deduplicator.Delete(releaseCtx, source, eventID)
}

func (v *Verifier) verifyStandardWebhooks(headers http.Header, body []byte, now time.Time) (string, time.Time, error) {
	id := getHeader(headers, "webhook-id")
	if id == "" {
		return "", time.Time{}, ErrMissingWebhookID
	}

	tsStr := getHeader(headers, "webhook-timestamp")
	if tsStr == "" {
		return "", time.Time{}, ErrMissingTimestamp
	}
	tsTime, err := v.parseAndCheckUnixTimestamp(tsStr, now)
	if err != nil {
		return "", time.Time{}, err
	}

	sigHeader := getHeader(headers, "webhook-signature")
	if sigHeader == "" {
		return "", time.Time{}, ErrMissingSignature
	}

	var sigCandidates [][]byte
	for _, token := range strings.Fields(sigHeader) {
		version, encoded, ok := strings.Cut(token, ",")
		if !ok || version != "v1" || encoded == "" {
			continue
		}
		sigBytes, decErr := decodeBase64Flexible(encoded)
		if decErr != nil {
			continue
		}
		sigCandidates = append(sigCandidates, sigBytes)
	}
	if len(sigCandidates) == 0 {
		return "", time.Time{}, ErrInvalidSignature
	}

	if !v.matchesAnySecretStream(sha256.New, sigCandidates, func(mac hash.Hash) {
		_, _ = mac.Write([]byte(id))
		_, _ = mac.Write([]byte("."))
		_, _ = mac.Write([]byte(tsStr))
		_, _ = mac.Write([]byte("."))
		_, _ = mac.Write(body)
	}) {
		return "", time.Time{}, ErrInvalidSignature
	}
	return id, tsTime, nil
}

func (v *Verifier) verifyStripe(headers http.Header, body []byte, now time.Time) (time.Time, error) {
	sigHeader := getHeader(headers, "Stripe-Signature")
	if sigHeader == "" {
		return time.Time{}, ErrMissingSignature
	}

	var (
		tsStr     string
		hasTS     bool
		v1HexSigs []string
	)
	for _, part := range strings.Split(sigHeader, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, val, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		val = strings.TrimSpace(val)
		switch k {
		case "t":
			if !hasTS {
				tsStr = val
				hasTS = true
			}
		case "v1":
			if val != "" {
				v1HexSigs = append(v1HexSigs, val)
			}
		}
	}

	if !hasTS || tsStr == "" {
		return time.Time{}, ErrMissingTimestamp
	}
	tsTime, err := v.parseAndCheckUnixTimestamp(tsStr, now)
	if err != nil {
		return time.Time{}, err
	}
	if len(v1HexSigs) == 0 {
		return time.Time{}, ErrMissingSignature
	}

	var sigCandidates [][]byte
	for _, hexSig := range v1HexSigs {
		b, decErr := hex.DecodeString(hexSig)
		if decErr != nil {
			continue
		}
		sigCandidates = append(sigCandidates, b)
	}
	if len(sigCandidates) == 0 {
		return time.Time{}, ErrInvalidSignature
	}

	if !v.matchesAnySecretStream(sha256.New, sigCandidates, func(mac hash.Hash) {
		_, _ = mac.Write([]byte(tsStr))
		_, _ = mac.Write([]byte("."))
		_, _ = mac.Write(body)
	}) {
		return time.Time{}, ErrInvalidSignature
	}
	return tsTime, nil
}

func (v *Verifier) verifyGitHub(headers http.Header, body []byte) (string, error) {
	sigHeader := getHeader(headers, "X-Hub-Signature-256")
	if sigHeader == "" {
		return "", ErrMissingSignature
	}
	hexPart, ok := strings.CutPrefix(sigHeader, "sha256=")
	if !ok || hexPart == "" {
		return "", ErrInvalidSignature
	}
	sigBytes, err := hex.DecodeString(hexPart)
	if err != nil {
		return "", ErrInvalidSignature
	}
	if !v.matchesAnySecret(sha256.New, body, [][]byte{sigBytes}) {
		return "", ErrInvalidSignature
	}
	return getHeader(headers, "X-GitHub-Delivery"), nil
}

func (v *Verifier) verifyShopify(headers http.Header, body []byte) (string, error) {
	sigHeader := getHeader(headers, "X-Shopify-Hmac-Sha256")
	if sigHeader == "" {
		return "", ErrMissingSignature
	}
	sigBytes, err := decodeBase64Flexible(sigHeader)
	if err != nil {
		return "", ErrInvalidSignature
	}
	if !v.matchesAnySecret(sha256.New, body, [][]byte{sigBytes}) {
		return "", ErrInvalidSignature
	}
	return getHeader(headers, "X-Shopify-Webhook-Id"), nil
}

func (v *Verifier) verifyHMAC(headers http.Header, body []byte, now time.Time) (string, time.Time, error) {
	var (
		tsStr  string
		tsTime time.Time
		err    error
	)
	if v.hmacCfg.TimestampHeader != "" {
		tsStr = getHeader(headers, v.hmacCfg.TimestampHeader)
		if tsStr == "" {
			return "", time.Time{}, ErrMissingTimestamp
		}
		tsTime, err = v.parseAndCheckUnixTimestamp(tsStr, now)
		if err != nil {
			return "", time.Time{}, err
		}
	}

	sigHeader := getHeader(headers, v.hmacCfg.HeaderName)
	if sigHeader == "" {
		return "", time.Time{}, ErrMissingSignature
	}
	if v.hmacCfg.Prefix != "" {
		var ok bool
		sigHeader, ok = strings.CutPrefix(sigHeader, v.hmacCfg.Prefix)
		if !ok {
			return "", time.Time{}, ErrInvalidSignature
		}
	}
	if sigHeader == "" {
		return "", time.Time{}, ErrInvalidSignature
	}

	var sigBytes []byte
	switch v.hmacCfg.Encoding {
	case EncodingHex:
		sigBytes, err = hex.DecodeString(sigHeader)
	case EncodingBase64:
		sigBytes, err = decodeBase64Flexible(sigHeader)
	default:
		return "", time.Time{}, ErrInvalidHMACConfig
	}
	if err != nil {
		return "", time.Time{}, ErrInvalidSignature
	}

	newHash := sha256.New
	if v.hmacCfg.Hash == HashSHA512 {
		newHash = sha512.New
	}

	var matched bool
	if v.hmacCfg.SignedTemplate == "timestamp.body" {
		matched = v.matchesAnySecretStream(newHash, [][]byte{sigBytes}, func(mac hash.Hash) {
			_, _ = mac.Write([]byte(tsStr))
			_, _ = mac.Write([]byte("."))
			_, _ = mac.Write(body)
		})
	} else {
		matched = v.matchesAnySecret(newHash, body, [][]byte{sigBytes})
	}
	if !matched {
		return "", time.Time{}, ErrInvalidSignature
	}

	var defaultID string
	if v.hmacCfg.IDHeader != "" {
		defaultID = getHeader(headers, v.hmacCfg.IDHeader)
	}
	return defaultID, tsTime, nil
}

func (v *Verifier) parseAndCheckUnixTimestamp(tsStr string, now time.Time) (time.Time, error) {
	sec, err := strconv.ParseInt(strings.TrimSpace(tsStr), 10, 64)
	if err != nil {
		return time.Time{}, ErrInvalidTimestamp
	}
	tsTime := time.Unix(sec, 0).UTC()
	if !v.disableTimestampCheck {
		if tsTime.Before(now.Add(-v.tolerance)) || tsTime.After(now.Add(v.tolerance)) {
			return time.Time{}, ErrTimestampExpired
		}
	}
	return tsTime, nil
}

func (v *Verifier) matchesAnySecret(newHash func() hash.Hash, payload []byte, sigCandidates [][]byte) bool {
	return v.matchesAnySecretStream(newHash, sigCandidates, func(mac hash.Hash) {
		_, _ = mac.Write(payload)
	})
}

func (v *Verifier) matchesAnySecretStream(newHash func() hash.Hash, sigCandidates [][]byte, writePayload func(hash.Hash)) bool {
	for _, secret := range v.secrets {
		mac := hmac.New(newHash, secret)
		writePayload(mac)
		expected := mac.Sum(nil)
		for _, candidate := range sigCandidates {
			if hmac.Equal(expected, candidate) {
				return true
			}
		}
	}
	return false
}

func decodeSecrets(scheme Scheme, secrets []string) ([][]byte, error) {
	if len(secrets) == 0 {
		return nil, ErrInvalidSecret
	}
	decoded := make([][]byte, 0, len(secrets))
	for _, raw := range secrets {
		if raw == "" {
			return nil, ErrInvalidSecret
		}
		if scheme == SchemeStandardWebhooks {
			encoded := strings.TrimPrefix(raw, "whsec_")
			if encoded == "" {
				return nil, ErrInvalidSecret
			}
			b, err := decodeBase64Flexible(encoded)
			if err != nil || len(b) == 0 {
				return nil, ErrInvalidSecret
			}
			decoded = append(decoded, b)
			continue
		}
		decoded = append(decoded, []byte(raw))
	}
	return decoded, nil
}

func normalizeAndValidateHMACConfig(cfg HMACConfig) (HMACConfig, error) {
	cfg.HeaderName = strings.TrimSpace(cfg.HeaderName)
	cfg.IDHeader = strings.TrimSpace(cfg.IDHeader)
	if cfg.HeaderName == "" {
		return HMACConfig{}, ErrInvalidHMACConfig
	}
	if cfg.Hash == "" {
		cfg.Hash = HashSHA256
	} else {
		cfg.Hash = HashAlg(strings.ToLower(string(cfg.Hash)))
	}
	if cfg.Hash != HashSHA256 && cfg.Hash != HashSHA512 {
		return HMACConfig{}, ErrInvalidHMACConfig
	}

	if cfg.Encoding == "" {
		cfg.Encoding = EncodingHex
	} else {
		cfg.Encoding = SigEncoding(strings.ToLower(string(cfg.Encoding)))
	}
	if cfg.Encoding != EncodingHex && cfg.Encoding != EncodingBase64 {
		return HMACConfig{}, ErrInvalidHMACConfig
	}

	if cfg.TimestampFormat == "" {
		cfg.TimestampFormat = "unix"
	} else {
		cfg.TimestampFormat = strings.ToLower(cfg.TimestampFormat)
	}
	if cfg.TimestampFormat != "unix" {
		return HMACConfig{}, ErrInvalidHMACConfig
	}

	if cfg.TimestampHeader != "" && strings.TrimSpace(cfg.TimestampHeader) == "" {
		return HMACConfig{}, ErrInvalidHMACConfig
	}
	cfg.TimestampHeader = strings.TrimSpace(cfg.TimestampHeader)
	if cfg.SignedTemplate != "" && cfg.SignedTemplate != "timestamp.body" {
		return HMACConfig{}, ErrInvalidHMACConfig
	}
	if cfg.TimestampHeader != "" && cfg.SignedTemplate == "" {
		return HMACConfig{}, ErrInvalidHMACConfig
	}
	if cfg.SignedTemplate == "timestamp.body" && cfg.TimestampHeader == "" {
		return HMACConfig{}, ErrInvalidHMACConfig
	}

	return cfg, nil
}

func decodeBase64Flexible(s string) ([]byte, error) {
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(s)
}

func getHeader(headers http.Header, key string) string {
	if len(headers) == 0 {
		return ""
	}
	if val := headers.Get(key); val != "" {
		return val
	}
	for k, vals := range headers {
		if strings.EqualFold(k, key) && len(vals) > 0 {
			return vals[0]
		}
	}
	return ""
}
