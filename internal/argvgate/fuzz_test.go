package argvgate

import (
	"bytes"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"pwnix/internal/domain"
)

// FuzzGateFailClosed ensures arbitrary command strings never panic Gate and
// that any accepted command produces a deterministic, canonical, allowlisted,
// shell-free plan. Rejected inputs must never return partial plan data.
func FuzzGateFailClosed(f *testing.F) {
	seeds := []string{
		"curl -s https://example.com",
		"curl -s https://example.com > /work/out/body.txt",
		"curl -s https://example.com; curl -s https://example.com",
		"curl -s https://example.com && curl -s https://example.com",
		"curl -s https://example.com || curl -s https://example.com",
		"openssl x509 -in /work/input/cert.pem -noout -subject",
		"openssl s_client -connect 10.20.30.40:8080 -brief",
		"LC_ALL=C curl -s https://example.com",
		"curl $(id)",
		"curl `id`",
		"curl\nid",
		"curl\x00",
		"curl \u200b",
		"bash -c id",
		"curl https://example.com > /etc/passwd",
		strings.Repeat("curl ", 1000),
	}
	for _, seed := range seeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		ctx := realManifestContext(t, []string{ToolName})
		ctx.Policy.L3GatewayEnabled = true
		ctx.ScopeRules = append(ctx.ScopeRules, domain.ScopeRule{
			ID: "rule-ip-2", EngagementID: "eng-1", Type: domain.ScopeIP,
			Value: "10.20.30.40", Ports: "8080", CreatedAt: ctx.Now,
		})
		res, err := Gate(ctx, input, nil)
		if err != nil {
			if len(res.CanonicalJSON) != 0 || res.SHA256 != "" {
				t.Fatalf("Gate returned partial result on error for %q", input)
			}
			return
		}
		if len(res.CanonicalJSON) == 0 || len(res.SHA256) != 64 {
			t.Fatalf("Gate accepted %q but returned empty plan/hash", input)
		}
		if len(res.Plan.Command.Segments) == 0 || len(res.Plan.Command.Segments) > 8 {
			t.Fatalf("accepted plan for %q has invalid segment count %d", input, len(res.Plan.Command.Segments))
		}
		for _, seg := range res.Plan.Command.Segments {
			if len(seg.Argv) == 0 || (seg.Argv[0] != "curl" && seg.Argv[0] != "openssl") {
				t.Fatalf("accepted plan for %q contains non-allowlisted command %q", input, seg.Argv[0])
			}
			for _, arg := range seg.Argv {
				if !utf8.ValidString(arg) {
					t.Fatalf("accepted plan for %q contains invalid UTF-8 argv", input)
				}
				for _, r := range arg {
					if r == 0 || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
						t.Fatalf("accepted plan for %q contains control/format rune in argv", input)
					}
					if r == '$' || r == '`' {
						t.Fatalf("accepted plan for %q contains expansion metacharacter in argv", input)
					}
				}
			}
		}
		canonical, sha, err := CanonicalPlanSHA256(res.Plan)
		if err != nil {
			t.Fatalf("accepted plan for %q failed re-canonicalization: %v", input, err)
		}
		if !bytes.Equal(canonical, res.CanonicalJSON) || sha != res.SHA256 {
			t.Fatalf("accepted plan for %q is not canonical/deterministic", input)
		}
		res2, err := Gate(ctx, input, nil)
		if err != nil {
			t.Fatalf("second Gate call for %q failed: %v", input, err)
		}
		if res2.SHA256 != res.SHA256 || !bytes.Equal(res2.CanonicalJSON, res.CanonicalJSON) {
			t.Fatalf("Gate result for %q is not deterministic", input)
		}
	})
}

// FuzzParseStrictSecurity verifies parser strictness/canonicalization
// determinism under arbitrary input without panics.
func FuzzParseStrictSecurity(f *testing.F) {
	seeds := []string{
		"curl -s https://example.com",
		"curl 'https://example.com/?a=1&b=2'",
		"curl \"a b\" > /work/out/x",
		"curl https://example.com; curl https://example.com && curl https://example.com",
		"curl $(id)",
		"curl `id`",
		"curl\nid",
		"curl\x00",
		"curl \u200b",
		"curl {{PWNIX_CRED_USER}}",
		"LC_ALL=C curl https://example.com",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, input string) {
		cmd, err := Parse(input, DefaultParseOptions())
		if err != nil {
			return
		}
		if len(cmd.Segments) == 0 || len(cmd.Segments) > 8 {
			t.Fatalf("Parse(%q) returned invalid segment count", input)
		}
		for _, seg := range cmd.Segments {
			if len(seg.Argv) == 0 || len(seg.Argv) > 64 {
				t.Fatalf("Parse(%q) returned invalid argv length", input)
			}
			for _, arg := range seg.Argv {
				if !utf8.ValidString(arg) {
					t.Fatalf("Parse(%q) returned invalid UTF-8 argv", input)
				}
				for _, r := range arg {
					if r == 0 || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
						t.Fatalf("Parse(%q) accepted control/format rune in argv", input)
					}
					if r == '$' || r == '`' {
						t.Fatalf("Parse(%q) accepted expansion metacharacter in argv", input)
					}
				}
			}
		}
		first, err := Canonicalize(cmd)
		if err != nil {
			t.Fatalf("Parse succeeded but Canonicalize failed for %q: %v", input, err)
		}
		second, sha, err := CanonicalSHA256(cmd)
		if err != nil {
			t.Fatalf("CanonicalSHA256 failed for %q: %v", input, err)
		}
		if !bytes.Equal(first, second) || SHA256Hex(first) != sha {
			t.Fatalf("canonicalization not deterministic for %q", input)
		}
	})
}
