package toolexec

import (
	"strings"
	"testing"
)

func TestM9SecurityExfilParserAndManifest(t *testing.T) {
	// Exfil parser rejects third-party destinations, arbitrary fields and secrets.
	bad := []string{
		`{"channel":"http","destination_id":"https://evil.example/upload","bytes_sent":1,"chunks":1,"status":"sent_confirmed"}`,
		`{"channel":"http","destination_id":"oast-http","bytes_sent":1,"chunks":1,"status":"sent_confirmed","password":"secret"}`,
		`{"channel":"http","destination_id":"oast-http","bytes_sent":1,"chunks":1,"status":"sent_confirmed"} trailing`,
	}
	for _, raw := range bad {
		if _, ok := ParseToolOutput("exfil-json", []byte(raw), 1<<20); ok {
			t.Fatalf("unsafe exfil metric accepted: %s", raw)
		}
	}
	// No M9 manifest accepts a free-form URL/host field.
	for _, name := range []string{"exfil_send", "impacket_action", "netexec_action"} {
		m, ok := lookupManifest(name)
		if !ok {
			continue
		}
		lower := strings.ToLower(string(m.InputSchema))
		if strings.Contains(lower, `"url"`) || strings.Contains(lower, `"host"`) {
			t.Fatalf("manifest %s must not accept free-form url/host", name)
		}
	}
}
