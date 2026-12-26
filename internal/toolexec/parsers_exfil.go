package toolexec

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	maxExfilParserInputBytes = 64 << 10
	maxExfilBytesSent        = int64(1 << 20)
	maxExfilChunks           = 10000
)

var exfilAllowedDestinations = map[string]bool{
	"oast-http":  true,
	"oast-dns":   true,
	"target-smb": true,
	"target-c2":  true,
}

func init() {
	mustRegisterExfilParser("exfil-json", parseExfilJSONOutput)
}

func mustRegisterExfilParser(name string, fn ParserFunc) {
	if err := RegisterParser(name, fn); err != nil {
		panic(fmt.Sprintf("toolexec: register exfil parser %s: %v", name, err))
	}
}

// parseExfilJSONOutput strictly parses the rt-exfil metric JSON
// {channel,destination_id,bytes_sent,chunks,status,marker?. Unknown fields,
// malformed JSON, out-of-range values, non-allowlisted destinations and bad
// statuses fail closed (returns false so callers treat output as untrusted).
func parseExfilJSONOutput(input []byte, maxBytes int) (string, bool) {
	if len(input) == 0 || len(input) > maxExfilParserInputBytes {
		return "", false
	}
	trimmed := bytes.TrimSpace(input)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return "", false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	var raw struct {
		Channel       string      `json:"channel"`
		DestinationID string      `json:"destination_id"`
		BytesSent     json.Number `json:"bytes_sent"`
		Chunks        json.Number `json:"chunks"`
		Marker        *string     `json:"marker"`
		Status        string      `json:"status"`
	}
	if err := dec.Decode(&raw); err != nil {
		return "", false
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return "", false
	}
	switch raw.Channel {
	case "http", "dns", "smb", "c2":
	default:
		return "", false
	}
	if !exfilAllowedDestinations[raw.DestinationID] {
		return "", false
	}
	switch raw.Status {
	case "sent_confirmed", "sent_unconfirmed", "failed":
	default:
		return "", false
	}
	bytesSent, err := raw.BytesSent.Int64()
	if err != nil || bytesSent < 0 || bytesSent > maxExfilBytesSent {
		return "", false
	}
	chunks, err := raw.Chunks.Int64()
	if err != nil || chunks < 0 || chunks > maxExfilChunks {
		return "", false
	}
	marker := ""
	if raw.Marker != nil {
		marker = strings.TrimSpace(*raw.Marker)
		if !strings.HasPrefix(marker, "RT-CANARY-") || len(marker) > 128 || strings.ContainsAny(marker, "\r\n\t ") {
			return "", false
		}
	}
	out := map[string]any{
		"channel": raw.Channel, "destination_id": raw.DestinationID,
		"bytes_sent": bytesSent, "chunks": chunks, "status": raw.Status,
	}
	if marker != "" {
		out["marker"] = marker
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		return "", false
	}
	if maxBytes > 0 && len(encoded) > maxBytes {
		return "", false
	}
	return string(encoded), true
}
