package toolcatalog

import (
	"strings"
	"testing"
)

func TestM9AllowlistDeepening(t *testing.T) {
	m, ok := Get("impacket_action")
	if !ok {
		t.Fatal("impacket_action missing")
	}
	requireContains := func(s, want string) {
		if !strings.Contains(s, want) {
			t.Fatalf("expected %q in %q", want, s)
		}
	}
	requireContains(string(m.InputSchema), `"rpcdump"`)

	// rpcdump is read-only recon and builds a fixed argv with credential placeholder.
	argv, err := BuildArgs(m, map[string]any{
		"action": "rpcdump", "target": "10.0.0.5", "credential_ref": "cred-1",
	})
	if err != nil {
		t.Fatalf("rpcdump args: %v", err)
	}
	joined := strings.Join(argv, " ")
	requireContains(joined, "/opt/venv/bin/rpcdump.py")
	requireContains(joined, "{{PWNIX_CRED_USER}}")
	ep, err := ActionPolicyForManifest(m, map[string]any{"action": "rpcdump", "target": "10.0.0.5", "credential_ref": "cred-1"})
	if err != nil || ep.ApprovalClass != "recon" || !ep.RequiresApproval {
		t.Fatalf("rpcdump policy: %+v err=%v", ep, err)
	}
	// lookupsid remains present unchanged.
	if _, err := BuildArgs(m, map[string]any{"action": "lookupsid", "target": "10.0.0.5", "credential_ref": "cred-1"}); err != nil {
		t.Fatalf("lookupsid: %v", err)
	}
	// Forbidden Impacket actions stay rejected.
	for _, forbidden := range []string{"psexec", "smbexec", "ntlmrelayx", "smbclient_get"} {
		if _, err := BuildArgs(m, map[string]any{"action": forbidden, "target": "10.0.0.5", "credential_ref": "cred-1"}); err == nil {
			t.Fatalf("forbidden action %q accepted", forbidden)
		}
	}
}
