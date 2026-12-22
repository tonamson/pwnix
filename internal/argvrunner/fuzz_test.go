package argvrunner

import "testing"

const fuzzValidPlanJSON = `{
  "schema_version": 1,
  "tool": "gated_bash",
  "command": {
    "kind": "simple",
    "segments": [{"argv": ["curl", "-s", "https://example.com"], "env": [], "redirects": []}],
    "ops": [],
    "redirects": []
  },
  "segments": [{
    "index": 0,
    "name": "curl",
    "executable": "/usr/bin/curl",
    "argv": ["curl", "-s", "https://example.com"],
    "env": [],
    "redirects": [],
    "targets": [],
    "network_mode": "proxy",
    "risk": "medium",
    "approval_class": "recon",
    "requires_approval": true,
    "requires_credential": false,
    "output_parser": "text"
  }],
  "targets": [],
  "network_mode": "proxy",
  "timeout_seconds": 10,
  "image": "pwnix-sandbox-web:local",
  "risk": "medium",
  "approval_class": "recon",
  "requires_approval": true,
  "redirects": [],
  "scope_check": [],
  "scope_rules_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "rate_rules_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "output_parser": "text"
}`

func FuzzParseAndValidatePlan(f *testing.F) {
	f.Add([]byte(fuzzValidPlanJSON))
	f.Add([]byte(`{"schema_version":1,"tool":"gated_bash"}`))
	f.Add([]byte(`{"schema_version":1,"tool":"gated_bash","tool":"gated_bash"}`))
	f.Add([]byte(`not json`))
	f.Add([]byte(``))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := parsePlan(data)
		if err != nil {
			return
		}
		if err := validatePlan(p, []string{"/usr/bin"}, defaultAllowedCommands); err != nil {
			return
		}
		if p.SchemaVersion != 1 || p.Tool != "gated_bash" {
			t.Fatalf("validated plan has wrong header")
		}
		if len(p.Command.Segments) == 0 || len(p.Command.Segments) > 8 {
			t.Fatalf("validated plan has invalid segment count")
		}
		for _, seg := range p.Command.Segments {
			if len(seg.Argv) == 0 || len(seg.Argv) > 64 {
				t.Fatalf("validated plan has invalid argv length")
			}
			if !commandNamePattern.MatchString(seg.Argv[0]) || deniedCommandNames[seg.Argv[0]] {
				t.Fatalf("validated plan has denied command %q", seg.Argv[0])
			}
			for _, arg := range seg.Argv {
				if !printableText(arg, 2048) {
					t.Fatalf("validated plan has unsafe argv")
				}
			}
		}
	})
}
