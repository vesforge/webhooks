package core

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"maps"
	"slices"
	"strings"
	"time"
)

// GenerateID generates a 32-hex-char time-ordered identifier (UUIDv7-style layout).
func GenerateID(now time.Time) string {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var raw [16]byte
	ms := uint64(now.UnixMilli())
	binary.BigEndian.PutUint32(raw[0:4], uint32(ms>>16))
	binary.BigEndian.PutUint16(raw[4:6], uint16(ms))
	if _, err := rand.Read(raw[6:]); err != nil {
		binary.BigEndian.PutUint64(raw[6:14], uint64(now.UnixNano()))
	}
	raw[6] = (raw[6] & 0x0f) | 0x70
	raw[8] = (raw[8] & 0x3f) | 0x80
	return hex.EncodeToString(raw[:])
}

// SanitizeUTF8 normalizes invalid UTF-8 sequences and NUL bytes, then truncates
// on a rune boundary so the resulting string is at most maxBytes bytes long.
func SanitizeUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || s == "" {
		return ""
	}
	clean := strings.ToValidUTF8(s, "\ufffd")
	clean = strings.ReplaceAll(clean, "\x00", "\ufffd")
	if len(clean) <= maxBytes {
		return clean
	}
	cut := 0
	for i := range clean {
		if i > maxBytes {
			break
		}
		cut = i
	}
	return clean[:cut]
}

func cloneBytes(src []byte) []byte {
	if src == nil {
		return nil
	}
	dst := make([]byte, len(src))
	copy(dst, src)
	return dst
}

func cloneStringSlice(src []string) []string {
	if src == nil {
		return nil
	}
	return slices.Clone(src)
}

func cloneStringMap(src map[string]string) map[string]string {
	if src == nil {
		return nil
	}
	return maps.Clone(src)
}

func cloneTimePtr(src *time.Time) *time.Time {
	if src == nil {
		return nil
	}
	ts := src.UTC()
	return &ts
}

func cloneEndpoint(ep Endpoint) Endpoint {
	ep.PreviousSecretExpiresAt = cloneTimePtr(ep.PreviousSecretExpiresAt)
	ep.EventTypes = cloneStringSlice(ep.EventTypes)
	ep.CircuitOpenUntil = cloneTimePtr(ep.CircuitOpenUntil)
	ep.DisabledAt = cloneTimePtr(ep.DisabledAt)
	ep.Metadata = cloneStringMap(ep.Metadata)
	ep.CreatedAt = ep.CreatedAt.UTC()
	ep.UpdatedAt = ep.UpdatedAt.UTC()
	return ep
}

func cloneDelivery(d Delivery) Delivery {
	d.Payload = cloneBytes(d.Payload)
	d.Headers = cloneStringMap(d.Headers)
	d.AvailableAt = d.AvailableAt.UTC()
	d.LockedUntil = cloneTimePtr(d.LockedUntil)
	d.CreatedAt = d.CreatedAt.UTC()
	d.DeliveredAt = cloneTimePtr(d.DeliveredAt)
	return d
}
