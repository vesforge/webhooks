package webhooks

import (
	"errors"
	"net/http"
	"time"

	"go.laravel.com/web"

	"github.com/vesforge/webhooks/core"
	"github.com/vesforge/webhooks/inbound"
)

// VerifyWebhook is a Laravel Go HTTP middleware that verifies inbound webhook
// signatures, enforces payload size limits and replay tolerance, optionally
// deduplicates events, and attaches the VerifiedEvent to the request context.
//
// When Verifier is non-nil, it is used directly; otherwise a Verifier is built
// from Secrets, Scheme, HMACConfig, Tolerance, MaxBodyBytes, IDHeader,
// IDExtractor, and deduplication fields.
//
// If the downstream handler returns HTTP 5xx or panics, the deduplication marker
// is released so sender retries are processed.
type VerifyWebhook struct {
	// Verifier optionally supplies a pre-configured inbound.Verifier.
	Verifier *inbound.Verifier

	// Secrets supplies one or more signing secrets (used when Verifier is nil).
	Secrets []string

	// Scheme selects the signature verification protocol (defaults to Standard Webhooks).
	Scheme inbound.Scheme

	// HMACConfig configures generic HMAC verification when Scheme is inbound.SchemeHMAC.
	HMACConfig *inbound.HMACConfig

	// IDHeader overrides the header used to extract VerifiedEvent.ID.
	IDHeader string

	// IDExtractor overrides extraction of VerifiedEvent.ID after signature verification.
	// When Scheme is inbound.SchemeStripe and deduplication is enabled with neither
	// IDHeader nor IDExtractor set, inbound.StripeJSONIDExtractor is wired automatically.
	IDExtractor func(headers http.Header, body []byte) string

	// Tolerance sets the timestamp replay tolerance window (defaults to 5m).
	Tolerance time.Duration

	// MaxBodyBytes caps the request body size read during verification (defaults to 1 MiB).
	MaxBodyBytes int64

	// Deduplicate enables post-verification event deduplication.
	Deduplicate bool

	// DedupTTL sets the deduplication retention TTL (defaults to 24h).
	DedupTTL time.Duration

	// DedupSource overrides the deduplication source namespace (defaults to Scheme).
	DedupSource string

	// Deduplicator optionally overrides database-backed deduplication resolution.
	Deduplicator inbound.Deduplicator

	// Connection names a configured Laravel Go database connection when resolving
	// the default store-backed Deduplicator.
	Connection string

	// Schema optionally specifies the PostgreSQL schema when resolving the store.
	Schema string

	// TablePrefix optionally specifies the SQL table prefix when resolving the store.
	TablePrefix string

	// RejectDuplicates causes duplicate webhooks to return 409 Conflict instead
	// of short-circuiting with 200 OK.
	RejectDuplicates bool

	// Clock optionally supplies the current time for timestamp and dedup checks.
	Clock core.Clock
}

// Handle verifies the inbound webhook request and injects VerifiedEvent into r.Context().
func (m VerifyWebhook) Handle(r *web.Request, next web.Next) *web.Response {
	if r == nil || r.Request == nil {
		return plainError(http.StatusBadRequest, "invalid request")
	}

	verifier, errResp := m.resolveVerifier(r)
	if errResp != nil {
		return errResp
	}

	ev, err := verifier.VerifyRequest(nil, r.Request)
	if err != nil {
		return mapVerifyError(err, m.RejectDuplicates)
	}

	reqCtx := r.Context()
	r = r.WithHTTP(r.Request.WithContext(inbound.WithVerifiedEvent(reqCtx, ev)))

	defer func() {
		if recVal := recover(); recVal != nil {
			_ = verifier.ReleaseDedup(reqCtx, ev.ID)
			panic(recVal)
		}
	}()

	resp := next(r)
	if resp != nil && resp.Status >= http.StatusInternalServerError {
		_ = verifier.ReleaseDedup(reqCtx, ev.ID)
	}
	return resp
}

func (m VerifyWebhook) resolveVerifier(r *web.Request) (*inbound.Verifier, *web.Response) {
	if m.Verifier != nil {
		return m.Verifier, nil
	}

	scheme := m.Scheme
	if scheme == "" {
		scheme = inbound.SchemeStandardWebhooks
	}

	var opts []inbound.Option
	if m.HMACConfig != nil {
		opts = append(opts, inbound.WithHMACConfig(*m.HMACConfig))
	}
	if m.IDHeader != "" {
		opts = append(opts, inbound.WithIDHeader(m.IDHeader))
	}
	idExtractor := m.IDExtractor
	if idExtractor == nil && scheme == inbound.SchemeStripe && (m.Deduplicate || m.Deduplicator != nil) && m.IDHeader == "" {
		idExtractor = inbound.StripeJSONIDExtractor
	}
	if idExtractor != nil {
		opts = append(opts, inbound.WithIDExtractor(idExtractor))
	}
	if m.Tolerance > 0 {
		opts = append(opts, inbound.WithTolerance(m.Tolerance))
	}
	if m.MaxBodyBytes > 0 {
		opts = append(opts, inbound.WithMaxBodyBytes(m.MaxBodyBytes))
	}
	if m.Clock != nil {
		opts = append(opts, inbound.WithClock(m.Clock))
	}

	if m.Deduplicate || m.Deduplicator != nil {
		dedup := m.Deduplicator
		if dedup == nil {
			st, err := StoresFromContext(r, Config{
				Connection:  m.Connection,
				Schema:      m.Schema,
				TablePrefix: m.TablePrefix,
			})
			if err != nil {
				return nil, plainError(http.StatusInternalServerError, "failed to resolve deduplication store")
			}
			dedup, err = inbound.NewStoreDeduplicator(st)
			if err != nil {
				return nil, plainError(http.StatusInternalServerError, "failed to initialize deduplication store")
			}
		}

		var dedupOpts []inbound.DedupOption
		if m.DedupSource != "" {
			dedupOpts = append(dedupOpts, inbound.WithDedupSource(m.DedupSource))
		}
		if m.DedupTTL > 0 {
			dedupOpts = append(dedupOpts, inbound.WithDedupTTL(m.DedupTTL))
		}
		opts = append(opts, inbound.WithDeduplicator(dedup, dedupOpts...))
	}

	verifier, err := inbound.NewVerifier(scheme, m.Secrets, opts...)
	if err != nil {
		return nil, plainError(http.StatusInternalServerError, "invalid webhook verifier configuration")
	}
	return verifier, nil
}

func mapVerifyError(err error, rejectDuplicates bool) *web.Response {
	switch {
	case errors.Is(err, inbound.ErrPayloadTooLarge):
		return plainError(http.StatusRequestEntityTooLarge, err.Error())
	case errors.Is(err, inbound.ErrDuplicateWebhook):
		if rejectDuplicates {
			return plainError(http.StatusConflict, err.Error())
		}
		return &web.Response{Status: http.StatusOK}
	case errors.Is(err, inbound.ErrMissingSignature),
		errors.Is(err, inbound.ErrMissingTimestamp),
		errors.Is(err, inbound.ErrInvalidTimestamp),
		errors.Is(err, inbound.ErrMissingWebhookID),
		errors.Is(err, inbound.ErrInvalidWebhookID):
		return plainError(http.StatusBadRequest, err.Error())
	case errors.Is(err, inbound.ErrInvalidSignature),
		errors.Is(err, inbound.ErrTimestampExpired):
		return plainError(http.StatusUnauthorized, err.Error())
	default:
		return plainError(http.StatusInternalServerError, "webhook verification failed")
	}
}

func plainError(status int, msg string) *web.Response {
	return &web.Response{
		Status: status,
		Header: http.Header{"Content-Type": []string{"text/plain; charset=utf-8"}},
		Body:   []byte(msg + "\n"),
	}
}
