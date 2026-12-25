package detection

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Event is one normalized telemetry record the bounded Sigma matcher evaluates.
// It carries only structured, redacted fields; it never holds a live handle to
// a target or a collector.
type Event struct {
	Source    string            `json:"source"`
	Channel   string            `json:"channel"`
	EventID   string            `json:"event_id"`
	Timestamp time.Time         `json:"timestamp"`
	Fields    map[string]string `json:"fields"`
	Raw       string            `json:"raw"`
}

// Batch is a bounded, redacted set of telemetry events parsed from a single
// source. Truncated reports whether the byte or event cap stopped ingestion
// before the input was exhausted.
type Batch struct {
	Events    []Event  `json:"events"`
	Bytes     int64    `json:"bytes"`
	Sources   []string `json:"sources"`
	Truncated bool     `json:"truncated"`
}

const (
	// DefaultTelemetryMaxBytes bounds one telemetry parse by default (8 MiB).
	DefaultTelemetryMaxBytes int64 = 8 << 20
	// MaxTelemetryMaxBytes is the hard ceiling for a telemetry parse (32 MiB).
	MaxTelemetryMaxBytes int64 = 32 << 20
	// MaxTelemetryEvents caps the number of events in one batch.
	MaxTelemetryEvents = 100_000
	// MaxTelemetryFieldBytes caps one field value or raw line after redaction.
	MaxTelemetryFieldBytes = 16 * 1024
	// MaxTelemetryLineBytes caps one JSONL input line before parsing.
	MaxTelemetryLineBytes = 256 * 1024
	// redactedToken replaces a value that looks like a secret.
	redactedToken = "[REDACTED]"
)

// telemetryLine is the on-disk JSONL shape for one raw telemetry record.
type telemetryLine struct {
	Channel   string            `json:"channel"`
	EventID   string            `json:"event_id"`
	Timestamp string            `json:"timestamp"`
	Fields    map[string]string `json:"fields"`
	Raw       string            `json:"raw"`
}

// ParseTelemetryJSONL parses newline-delimited JSON telemetry for one source
// into a bounded, redacted Batch. It is pure and offline: it performs no
// collection and holds no live handles. Blank lines are skipped; a malformed
// line is an error so a corrupt export is never silently treated as empty.
//
// maxBytes <= 0 selects DefaultTelemetryMaxBytes; a larger value is clamped to
// MaxTelemetryMaxBytes. When the byte or event cap is reached the batch is
// marked Truncated and parsing stops without error.
func ParseTelemetryJSONL(source string, data []byte, maxBytes int64) (Batch, error) {
	source = strings.TrimSpace(source)
	if source == "" {
		return Batch{}, fmt.Errorf("%w: empty telemetry source", ErrInvalidSigma)
	}
	if !utf8.Valid(data) {
		return Batch{}, fmt.Errorf("%w: telemetry is not valid UTF-8", ErrInvalidSigma)
	}
	limit := maxBytes
	if limit <= 0 {
		limit = DefaultTelemetryMaxBytes
	}
	if limit > MaxTelemetryMaxBytes {
		limit = MaxTelemetryMaxBytes
	}

	batch := Batch{Sources: []string{source}}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), MaxTelemetryLineBytes)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		raw := bytes.TrimSpace(sc.Bytes())
		if len(raw) == 0 {
			continue
		}
		if batch.Bytes+int64(len(raw)) > limit || len(batch.Events) >= MaxTelemetryEvents {
			batch.Truncated = true
			break
		}
		var tl telemetryLine
		if err := json.Unmarshal(raw, &tl); err != nil {
			return Batch{}, fmt.Errorf("%w: telemetry line %d: %v", ErrInvalidSigma, lineNo, err)
		}
		ev := Event{
			Source:  source,
			Channel: strings.TrimSpace(tl.Channel),
			EventID: strings.TrimSpace(tl.EventID),
			Raw:     redactValue(tl.Raw),
			Fields:  map[string]string{},
		}
		if ts := strings.TrimSpace(tl.Timestamp); ts != "" {
			if t, err := parseTelemetryTime(ts); err == nil {
				ev.Timestamp = t
			}
		}
		for k, v := range tl.Fields {
			k = strings.TrimSpace(k)
			if k == "" {
				continue
			}
			ev.Fields[k] = redactValue(v)
		}
		batch.Events = append(batch.Events, ev)
		batch.Bytes += int64(len(raw))
	}
	if err := sc.Err(); err != nil {
		return Batch{}, fmt.Errorf("%w: telemetry scan: %v", ErrInvalidSigma, err)
	}
	return batch, nil
}

// parseTelemetryTime accepts RFC3339 and a couple of common log timestamp
// layouts, returning the zero time only on total failure (caller tolerates it).
func parseTelemetryTime(s string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized timestamp %q", s)
}

// redactValue bounds length and replaces secret-like whitespace tokens with a
// fixed marker, reusing the ingestion secret heuristic so staged telemetry
// never carries a live credential into events, matches or reports.
func redactValue(s string) string {
	if s == "" {
		return ""
	}
	if len(s) > MaxTelemetryFieldBytes {
		s = s[:MaxTelemetryFieldBytes]
		for len(s) > 0 && !utf8.ValidString(s) {
			s = s[:len(s)-1] // back off to a rune boundary
		}
	}
	// Whole-value check first: several secret patterns span whitespace (e.g.
	// "password: x", "Authorization: Bearer <token>", PEM headers) and would be
	// missed by the per-token pass below, so test the entire bounded value and
	// redact it wholesale on a hit.
	if looksSecretLike(s) {
		return redactedToken
	}
	if !strings.ContainsAny(s, " \t\r\n") {
		return s
	}
	// Scrub standalone secret-like tokens (cloud keys, JWTs) embedded in an
	// otherwise clean line, preserving the surrounding text.
	var b strings.Builder
	b.Grow(len(s))
	last := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n' {
			tok := s[last:i]
			if tok != "" && looksSecretLike(tok) {
				b.WriteString(redactedToken)
			} else {
				b.WriteString(tok)
			}
			if i < len(s) {
				b.WriteByte(s[i])
			}
			last = i + 1
		}
	}
	return b.String()
}

// SortedSources returns the batch sources in deterministic order.
func (b Batch) SortedSources() []string {
	out := append([]string(nil), b.Sources...)
	sort.Strings(out)
	return out
}
