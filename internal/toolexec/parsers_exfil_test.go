package toolexec

import (
	"encoding/json"
	"testing"
)

func TestExfilParser(t *testing.T) {
	good := []byte(`{"channel":"http","destination_id":"oast-http","bytes_sent":4096,"chunks":1,"marker":"RT-CANARY-eng-run-0123456789abcdef","status":"sent_confirmed"}`)
	out, ok := ParseToolOutput("exfil-json", good, 64*1024)
	if !ok {
		t.Fatal("valid exfil metric must parse")
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("parsed output not JSON: %v", err)
	}
	if parsed["destination_id"] != "oast-http" || parsed["status"] != "sent_confirmed" {
		t.Fatalf("unexpected parsed metric: %v", parsed)
	}
	if dnsOut, ok := ParseToolOutput("exfil-json", []byte(`{"channel":"dns","destination_id":"oast-dns","bytes_sent":0,"chunks":2,"status":"sent_unconfirmed"}`), 0); !ok || dnsOut == "" {
		t.Fatal("dns metric must parse")
	}

	bad := []string{
		`not-json`,
		`{"channel":"http","destination_id":"https://evil.example","bytes_sent":1,"chunks":1,"status":"sent_confirmed"}`,
		`{"channel":"ftp","destination_id":"oast-http","bytes_sent":1,"chunks":1,"status":"sent_confirmed"}`,
		`{"channel":"http","destination_id":"oast-http","bytes_sent":1,"chunks":1,"status":"weird"}`,
		`{"channel":"http","destination_id":"oast-http","bytes_sent":-1,"chunks":1,"status":"sent_confirmed"}`,
		`{"channel":"http","destination_id":"oast-http","bytes_sent":99999999,"chunks":1,"status":"sent_confirmed"}`,
		`{"channel":"http","destination_id":"oast-http","bytes_sent":1,"chunks":1,"marker":"bad marker","status":"sent_confirmed"}`,
		`{"channel":"http","destination_id":"oast-http","bytes_sent":1,"chunks":1,"status":"sent_confirmed","secret":"x"}`,
		`{"channel":"http","destination_id":"oast-http","bytes_sent":1,"chunks":1,"status":"sent_confirmed"} trailing`,
	}
	for _, raw := range bad {
		if _, ok := ParseToolOutput("exfil-json", []byte(raw), 64*1024); ok {
			t.Fatalf("bad exfil metric must be rejected: %s", raw)
		}
	}
}
