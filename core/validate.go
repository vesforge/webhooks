package core

import (
	"errors"
	"fmt"
	"strings"
)

// Column size limits shared by the SQL schemas (migrations/*/0001_init.sql).
const (
	MaxIDLength        = 64
	MaxEventTypeLength = 255
	MaxWorkerIDLength  = 128
	MaxSourceLength    = 128
	MaxEventIDLength   = 255
)

var (
	// ErrInvalidDelivery is returned when a delivery fails validation.
	ErrInvalidDelivery = errors.New("webhooks: invalid delivery")
	// ErrInvalidInboundEvent is returned when an inbound source or event ID fails validation.
	ErrInvalidInboundEvent = errors.New("webhooks: invalid inbound event")
	// ErrInvalidLeaseDuration is returned by ClaimBatch when leaseDuration <= 0.
	ErrInvalidLeaseDuration = errors.New("webhooks: lease duration must be positive")
)

func checkField(sentinel error, name, v string, maxLen int, required bool) error {
	if required && v == "" {
		return fmt.Errorf("%w: %s is required", sentinel, name)
	}
	if len(v) > maxLen {
		return fmt.Errorf("%w: %s exceeds %d bytes", sentinel, name, maxLen)
	}
	if strings.IndexByte(v, 0) >= 0 {
		return fmt.Errorf("%w: %s contains NUL byte", sentinel, name)
	}
	return nil
}

// ValidateEndpoint checks identifier/URL/secret fields for NUL bytes and schema length limits.
// Empty ID and URL keep returning ErrEmptyEndpointID and ErrEmptyURL.
func ValidateEndpoint(ep Endpoint) error {
	if ep.ID == "" {
		return ErrEmptyEndpointID
	}
	if ep.URL == "" {
		return ErrEmptyURL
	}
	if err := checkField(ErrInvalidEndpoint, "id", ep.ID, MaxIDLength, true); err != nil {
		return err
	}
	if err := checkField(ErrInvalidEndpoint, "url", ep.URL, 1<<16, true); err != nil {
		return err
	}
	if err := checkField(ErrInvalidEndpoint, "secret", ep.Secret, 1<<12, false); err != nil {
		return err
	}
	if err := checkField(ErrInvalidEndpoint, "previous secret", ep.PreviousSecret, 1<<12, false); err != nil {
		return err
	}
	for _, et := range ep.EventTypes {
		if err := checkField(ErrInvalidEndpoint, "event type", et, MaxEventTypeLength, true); err != nil {
			return err
		}
	}
	for k, v := range ep.Metadata {
		if strings.IndexByte(k, 0) >= 0 || strings.IndexByte(v, 0) >= 0 {
			return fmt.Errorf("%w: metadata contains NUL byte", ErrInvalidEndpoint)
		}
	}
	return nil
}

// ValidateDelivery checks identifier fields for presence, NUL bytes and schema length limits.
// An empty ID is allowed (stores generate one).
func ValidateDelivery(d Delivery) error {
	if err := checkField(ErrInvalidDelivery, "id", d.ID, MaxIDLength, false); err != nil {
		return err
	}
	if err := checkField(ErrInvalidDelivery, "endpoint id", d.EndpointID, MaxIDLength, true); err != nil {
		return err
	}
	if err := checkField(ErrInvalidDelivery, "event type", d.EventType, MaxEventTypeLength, true); err != nil {
		return err
	}
	if err := checkField(ErrInvalidDelivery, "locked by", d.LockedBy, MaxWorkerIDLength, false); err != nil {
		return err
	}
	for k, v := range d.Headers {
		if strings.IndexByte(k, 0) >= 0 || strings.IndexByte(v, 0) >= 0 {
			return fmt.Errorf("%w: header contains NUL byte", ErrInvalidDelivery)
		}
	}
	return nil
}

// ValidateWorkerID checks a lease owner identifier. Empty returns ErrEmptyWorkerID.
func ValidateWorkerID(workerID string) error {
	if workerID == "" {
		return ErrEmptyWorkerID
	}
	return checkField(ErrInvalidDelivery, "worker id", workerID, MaxWorkerIDLength, true)
}

// ValidateInboundKey checks an inbound deduplication (source, eventID) pair.
func ValidateInboundKey(source, eventID string) error {
	if err := checkField(ErrInvalidInboundEvent, "source", source, MaxSourceLength, true); err != nil {
		return err
	}
	return checkField(ErrInvalidInboundEvent, "event id", eventID, MaxEventIDLength, true)
}
