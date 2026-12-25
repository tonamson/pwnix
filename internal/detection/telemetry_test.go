package detection

import (
	"errors"
	"strings"
	"testing"
)

func TestTelemetryParseNormalizesAndRedacts(t *testing.T) {
	data := strings.Join([]string{
		`{"channel":"Security","event_id":"4688","timestamp":"2026-12-01T10:00:00Z","fields":{"Image":"C:\\x\\powershell.exe","CommandLine":"powershell -enc AAAA"},"raw":"proc create"}`,
		``,
		`{"channel":"Security","event_id":"4689","timestamp":"2026-12-01T10:00:01Z","fields":{"Token":"AKIAIOSFODNN7EXAMPLE"},"raw":"token AKIAIOSFODNN7EXAMPLE seen"}`,
	}, "\n")
	b, err := ParseTelemetryJSONL("winlog", []byte(data), 0)
	if err != nil {
		t.Fatalf("ParseTelemetryJSONL: %v", err)
	}
	if len(b.Events) != 2 {
		t.Fatalf("want 2 events, got %d", len(b.Events))
	}
	if b.Events[0].Source != "winlog" || b.Events[0].Channel != "Security" || b.Events[0].EventID != "4688" {
		t.Fatalf("event 0 normalization wrong: %+v", b.Events[0])
	}
	if b.Events[0].Timestamp.IsZero() {
		t.Fatalf("timestamp not parsed")
	}
	// Secret-like token must be redacted in both fields and raw.
	if got := b.Events[1].Fields["Token"]; got != redactedToken {
		t.Fatalf("want redacted token field, got %q", got)
	}
	if strings.Contains(b.Events[1].Raw, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("secret leaked into raw: %q", b.Events[1].Raw)
	}
	if !strings.Contains(b.Events[1].Raw, redactedToken) {
		t.Fatalf("raw not redacted: %q", b.Events[1].Raw)
	}
}

func TestTelemetryRedactsWhitespaceSpanningSecrets(t *testing.T) {
	// Patterns that span whitespace must still be redacted (per-token scrubbing
	// alone would miss them).
	cases := []struct {
		name string
		raw  string
	}{
		{"key-value-space", "password: hunter2supersecret"},
		{"bearer", "Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123"},
		{"pem-header", "-----BEGIN RSA PRIVATE KEY-----"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			line := `{"channel":"c","event_id":"1","fields":{"msg":"` + tc.raw + `"},"raw":"` + tc.raw + `"}`
			b, err := ParseTelemetryJSONL("harness", []byte(line), 0)
			if err != nil {
				t.Fatalf("ParseTelemetryJSONL: %v", err)
			}
			if got := b.Events[0].Fields["msg"]; got != redactedToken {
				t.Fatalf("field not redacted: %q", got)
			}
			if b.Events[0].Raw != redactedToken {
				t.Fatalf("raw not redacted: %q", b.Events[0].Raw)
			}
		})
	}
}

func TestTelemetryParseBounds(t *testing.T) {
	var lines []string
	for i := 0; i < 50; i++ {
		lines = append(lines, `{"channel":"c","event_id":"1","fields":{"k":"vvvvvvvvvv"},"raw":"xxxxxxxxxx"}`)
	}
	data := strings.Join(lines, "\n")
	b, err := ParseTelemetryJSONL("http", []byte(data), 200)
	if err != nil {
		t.Fatalf("ParseTelemetryJSONL: %v", err)
	}
	if !b.Truncated {
		t.Fatalf("expected truncation under tight byte cap")
	}
	if len(b.Events) >= 50 {
		t.Fatalf("byte cap not enforced, got %d events", len(b.Events))
	}
	if b.Bytes > 200 {
		t.Fatalf("recorded bytes %d exceed cap", b.Bytes)
	}
}

func TestTelemetryParseMalformedLineErrors(t *testing.T) {
	data := "{\"channel\":\"c\"}\n{not json}\n"
	_, err := ParseTelemetryJSONL("syslog", []byte(data), 0)
	if !errors.Is(err, ErrInvalidSigma) {
		t.Fatalf("want ErrInvalidSigma for malformed line, got %v", err)
	}
}

func TestTelemetryParseEmptySourceRejected(t *testing.T) {
	if _, err := ParseTelemetryJSONL("  ", []byte(`{"channel":"c"}`), 0); !errors.Is(err, ErrInvalidSigma) {
		t.Fatalf("want ErrInvalidSigma for empty source, got %v", err)
	}
}
