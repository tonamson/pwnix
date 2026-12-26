package toolcatalog

import (
	"strings"
	"testing"
)

func TestExfilArgs(t *testing.T) {
	m, ok := Get("exfil_send")
	if !ok {
		t.Fatal("exfil_send manifest must exist")
	}

	httpArgs := map[string]any{
		"staged_artifact_id": "art-1", "action": "http", "destination_id": "oast-http",
		"oast_session_id": "sess-1", "max_bytes": 4096, "timeout_s": 10,
	}
	argv, err := BuildArgs(m, httpArgs, ArgBuildContext{Endpoint: "127.0.0.1:8080", DestinationPath: "/rt-canary/marker"})
	if err != nil {
		t.Fatalf("http argv: %v", err)
	}
	joined := strings.Join(argv, " ")
	for _, want := range []string{
		"/usr/local/bin/rt-exfil", "--channel http", "--input /work/input/staged.bin",
		"--destination 127.0.0.1:8080", "--path /rt-canary/marker",
		"--max-bytes 4096", "--timeout 10", "--destination-id oast-http",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("http argv missing %q: %v", want, argv)
		}
	}
	if strings.Contains(joined, "--credential-file") {
		t.Fatalf("http argv must not include credential file: %v", argv)
	}

	// SMB requires target_id+credential_ref and uses the fixed credential file.
	if _, err := BuildArgs(m, map[string]any{
		"staged_artifact_id": "art-1", "action": "smb", "destination_id": "target-smb",
	}, ArgBuildContext{Endpoint: "10.0.0.5:445"}); err == nil {
		t.Fatal("smb without target_id/credential_ref must fail")
	}
	smbArgs := map[string]any{
		"staged_artifact_id": "art-1", "action": "smb", "destination_id": "target-smb",
		"target_id": "tgt-1", "credential_ref": "cred-1", "max_bytes": 2048, "timeout_s": 20,
	}
	smbArgv, err := BuildArgs(m, smbArgs, ArgBuildContext{Endpoint: "10.0.0.5:445", DestinationPath: "rt-exfil/canary.bin"})
	if err != nil {
		t.Fatalf("smb argv: %v", err)
	}
	if !strings.Contains(strings.Join(smbArgv, " "), "--credential-file /run/rt-cred/cred") {
		t.Fatalf("smb argv missing credential file: %v", smbArgv)
	}

	// DNS requires labels file and OAST session.
	dnsArgs := map[string]any{
		"staged_artifact_id": "art-1", "action": "dns", "destination_id": "oast-dns",
		"oast_session_id": "sess-1", "max_bytes": 4096, "timeout_s": 5,
	}
	dnsArgv, err := BuildArgs(m, dnsArgs, ArgBuildContext{Endpoint: "127.0.0.1:5353"})
	if err != nil {
		t.Fatalf("dns argv: %v", err)
	}
	if !strings.Contains(strings.Join(dnsArgv, " "), "--dns-labels-file /work/input/dns-labels.txt") {
		t.Fatalf("dns argv missing labels file: %v", dnsArgv)
	}

	// Rejections: wrong destination channel, credential_ref for HTTP, missing OAST
	// session, target_id on OAST, and size/wall-clock cap overflow.
	bad := []map[string]any{
		{"staged_artifact_id": "art-1", "action": "http", "destination_id": "oast-dns", "oast_session_id": "s"},
		{"staged_artifact_id": "art-1", "action": "http", "destination_id": "oast-http", "oast_session_id": "s", "credential_ref": "c"},
		{"staged_artifact_id": "art-1", "action": "http", "destination_id": "oast-http"},
		{"staged_artifact_id": "art-1", "action": "http", "destination_id": "oast-http", "oast_session_id": "s", "target_id": "t"},
		{"staged_artifact_id": "art-1", "action": "smb", "destination_id": "target-smb", "target_id": "t", "credential_ref": "c", "max_bytes": 1048576, "repeat": 3, "timeout_s": 50, "interval_s": 0},
		{"staged_artifact_id": "art-1", "action": "smb", "destination_id": "target-smb", "target_id": "t", "credential_ref": "c", "timeout_s": 120, "repeat": 2, "interval_s": 1},
	}
	for i, a := range bad {
		if _, err := BuildArgs(m, a, ArgBuildContext{Endpoint: "127.0.0.1:1"}); err == nil {
			t.Fatalf("bad args %d must fail: %v", i, a)
		}
	}
	if _, err := BuildArgs(m, httpArgs, ArgBuildContext{}); err == nil {
		t.Fatal("missing resolved endpoint must fail")
	}
}
