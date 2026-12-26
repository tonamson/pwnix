package exfil

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// SendMetrics is the strict metric emitted by the exfil sender wrapper and
// parsed by the toolexec exfil-json parser.
type SendMetrics struct {
	Channel       Channel `json:"channel"`
	DestinationID string  `json:"destination_id"`
	BytesSent     int64   `json:"bytes_sent"`
	Chunks        int     `json:"chunks"`
	Marker        string  `json:"marker,omitempty"`
	Status        string  `json:"status"`
}

// ValidateSendMetrics enforces the closed metric contract: allowlisted
// destination, known channel/status, bounded sizes and an optional valid
// canary marker.
func ValidateSendMetrics(m SendMetrics) error {
	if !m.Channel.Valid() {
		return fmt.Errorf("exfil: unsupported metric channel %q", m.Channel)
	}
	if _, ok := LookupDestination(m.DestinationID); !ok {
		return fmt.Errorf("%w: %q", ErrUnknownDestination, m.DestinationID)
	}
	if m.BytesSent < 0 || m.BytesSent > MaxMaxBytes {
		return errors.New("exfil: metric bytes_sent is out of range")
	}
	if m.Chunks < 0 || m.Chunks > 10000 {
		return errors.New("exfil: metric chunks is out of range")
	}
	switch m.Status {
	case "sent_confirmed", "sent_unconfirmed", "failed":
	default:
		return fmt.Errorf("exfil: unsupported metric status %q", m.Status)
	}
	if m.Marker != "" && !MarkerPattern.MatchString(strings.TrimSpace(m.Marker)) {
		return errors.New("exfil: metric marker is invalid")
	}
	return nil
}

// ParseSendMetrics strictly parses one wrapper metric JSON document.
func ParseSendMetrics(raw []byte) (SendMetrics, error) {
	var m SendMetrics
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return SendMetrics{}, err
	}
	if err := ValidateSendMetrics(m); err != nil {
		return SendMetrics{}, err
	}
	return m, nil
}
