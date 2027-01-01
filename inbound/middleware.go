package inbound

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/vesforge/webhooks/core"
)

type verifiedEventContextKey struct{}

// WithVerifiedEvent returns a copy of ctx carrying the verified inbound event.
func WithVerifiedEvent(ctx context.Context, ev VerifiedEvent) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, verifiedEventContextKey{}, ev)
}

// VerifiedEventFromContext retrieves the VerifiedEvent attached to ctx, if present.
func VerifiedEventFromContext(ctx context.Context) (VerifiedEvent, bool) {
	if ctx == nil {
		return VerifiedEvent{}, false
	}
	ev, ok := ctx.Value(verifiedEventContextKey{}).(VerifiedEvent)
	return ev, ok
}

// VerifyRequest reads a bounded request body (safely handling w == nil), restores r.Body
// for downstream handlers, and verifies the inbound webhook via v.Verify.
func (v *Verifier) VerifyRequest(w http.ResponseWriter, r *http.Request) (VerifiedEvent, error) {
	if v == nil {
		return VerifiedEvent{}, ErrUnsupportedScheme
	}
	if r == nil {
		return VerifiedEvent{}, errors.New("inbound: nil request")
	}

	var body []byte
	if r.Body != nil {
		limited := http.MaxBytesReader(w, r.Body, v.maxBodyBytes)
		var readErr error
		body, readErr = io.ReadAll(limited)
		_ = limited.Close()
		if readErr != nil {
			var maxErr *http.MaxBytesError
			if errors.As(readErr, &maxErr) {
				return VerifiedEvent{}, ErrPayloadTooLarge
			}
			return VerifiedEvent{}, readErr
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
	}

	return v.Verify(r.Context(), r.Header, body)
}

// MiddlewareOption configures inbound HTTP middleware behavior.
type MiddlewareOption func(*middlewareConfig)

type middlewareConfig struct {
	rejectDuplicates  bool
	duplicateHandler  http.HandlerFunc
	errorHandler      func(w http.ResponseWriter, r *http.Request, err error)
	releaseErrHandler func(r *http.Request, err error)
}

// WithReleaseErrorHandler registers a callback invoked when releasing a deduplication marker
// fails after a 5xx response or panic. Without it such errors are dropped, which suppresses
// sender retries until the marker expires.
func WithReleaseErrorHandler(fn func(r *http.Request, err error)) MiddlewareOption {
	return func(c *middlewareConfig) {
		c.releaseErrHandler = fn
	}
}

// WithRejectDuplicates controls whether duplicate webhooks return 409 Conflict instead of 200 OK.
func WithRejectDuplicates(reject bool) MiddlewareOption {
	return func(c *middlewareConfig) {
		c.rejectDuplicates = reject
	}
}

// WithDuplicateHandler installs a custom handler invoked when a verified duplicate is detected.
func WithDuplicateHandler(fn http.HandlerFunc) MiddlewareOption {
	return func(c *middlewareConfig) {
		c.duplicateHandler = fn
	}
}

// WithErrorHandler overrides default HTTP error status mapping on verification failure.
func WithErrorHandler(fn func(w http.ResponseWriter, r *http.Request, err error)) MiddlewareOption {
	return func(c *middlewareConfig) {
		c.errorHandler = fn
	}
}

// Middleware returns net/http middleware that verifies requests with v and injects VerifiedEvent into r.Context().
func Middleware(v *Verifier, opts ...MiddlewareOption) func(http.Handler) http.Handler {
	var cfg middlewareConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ev, err := v.VerifyRequest(w, r)
			if err != nil {
				if errors.Is(err, ErrDuplicateWebhook) {
					if cfg.duplicateHandler != nil {
						cfg.duplicateHandler(w, r)
						return
					}
					if cfg.rejectDuplicates {
						if cfg.errorHandler != nil {
							cfg.errorHandler(w, r, err)
							return
						}
						http.Error(w, http.StatusText(http.StatusConflict), http.StatusConflict)
						return
					}
					w.WriteHeader(http.StatusOK)
					return
				}

				if cfg.errorHandler != nil {
					cfg.errorHandler(w, r, err)
					return
				}

				status := httpStatusForVerifyError(err)
				http.Error(w, http.StatusText(status), status)
				return
			}

			ctx := WithVerifiedEvent(r.Context(), ev)
			rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
			var panicked bool
			release := func() {
				if relErr := v.ReleaseDedup(r.Context(), ev.ID); relErr != nil && cfg.releaseErrHandler != nil {
					cfg.releaseErrHandler(r, relErr)
				}
			}
			defer func() {
				if recVal := recover(); recVal != nil {
					panicked = true
					release()
					panic(recVal)
				}
				if !panicked && rec.status >= http.StatusInternalServerError {
					release()
				}
			}()
			next.ServeHTTP(rec, r.WithContext(ctx))
		})
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (s *statusRecorder) WriteHeader(code int) {
	if code >= 100 && code < 200 {
		s.ResponseWriter.WriteHeader(code)
		return
	}
	if !s.wroteHeader {
		s.status = code
		s.wroteHeader = true
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(p []byte) (int, error) {
	if !s.wroteHeader {
		s.status = http.StatusOK
		s.wroteHeader = true
	}
	return s.ResponseWriter.Write(p)
}

func (s *statusRecorder) Unwrap() http.ResponseWriter {
	return s.ResponseWriter
}

// Middleware returns net/http middleware bound to v.
func (v *Verifier) Middleware(opts ...MiddlewareOption) func(http.Handler) http.Handler {
	return Middleware(v, opts...)
}

func httpStatusForVerifyError(err error) int {
	switch {
	case errors.Is(err, ErrPayloadTooLarge):
		return http.StatusRequestEntityTooLarge
	case errors.Is(err, ErrDuplicateWebhook):
		return http.StatusConflict
	case errors.Is(err, ErrMissingSignature),
		errors.Is(err, ErrMissingTimestamp),
		errors.Is(err, ErrInvalidTimestamp),
		errors.Is(err, ErrMissingWebhookID),
		errors.Is(err, ErrInvalidWebhookID),
		errors.Is(err, core.ErrInvalidInboundEvent):
		return http.StatusBadRequest
	case errors.Is(err, ErrInvalidSignature),
		errors.Is(err, ErrTimestampExpired):
		return http.StatusUnauthorized
	default:
		return http.StatusInternalServerError
	}
}
