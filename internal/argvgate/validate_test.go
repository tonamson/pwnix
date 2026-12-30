package argvgate

import (
	"strings"
	"testing"
)

func requireRuleValidateOK(t *testing.T, rule Rule, argv []string, env []EnvAssignment) ValidatedCommand {
	t.Helper()
	vc, err := rule.Validate(argv, env)
	if err != nil {
		t.Fatalf("Validate(%#v, %#v) unexpected error: %v", argv, env, err)
	}
	if vc.Name != rule.Name {
		t.Fatalf("ValidatedCommand.Name = %q, want %q", vc.Name, rule.Name)
	}
	targets, err := rule.ExtractTargets(argv)
	if err != nil {
		t.Fatalf("ExtractTargets(%#v) unexpected error: %v", argv, err)
	}
	if len(targets) != len(vc.Targets) {
		t.Fatalf("ExtractTargets = %#v, Validate targets = %#v", targets, vc.Targets)
	}
	for i := range targets {
		if targets[i] != vc.Targets[i] {
			t.Fatalf("target mismatch: %#v vs %#v", targets, vc.Targets)
		}
	}
	return vc
}

func requireRuleValidateErr(t *testing.T, rule Rule, argv []string, env []EnvAssignment) {
	t.Helper()
	if _, err := rule.Validate(argv, env); err == nil {
		t.Fatalf("Validate(%#v, %#v) succeeded, want error", argv, env)
	}
	if len(env) == 0 {
		if _, err := rule.ExtractTargets(argv); err == nil {
			t.Fatalf("ExtractTargets(%#v) succeeded, want error", argv)
		}
	}
}

func TestCurlRuleAllowed(t *testing.T) {
	reg, err := DefaultRegistry()
	if err != nil {
		t.Fatalf("DefaultRegistry: %v", err)
	}
	rule, _ := reg.Lookup("curl")
	cases := []struct {
		name    string
		argv    []string
		env     []EnvAssignment
		targets []string
	}{
		{"basic", []string{"curl", "https://example.com"}, nil, []string{"https://example.com"}},
		{"silent", []string{"curl", "-s", "https://example.com/path?x=1"}, nil, []string{"https://example.com/path?x=1"}},
		{"show error long", []string{"curl", "--silent", "--show-error", "https://example.com"}, nil, []string{"https://example.com"}},
		{"head short", []string{"curl", "-I", "https://example.com"}, nil, []string{"https://example.com"}},
		{"head long", []string{"curl", "--head", "https://example.com"}, nil, []string{"https://example.com"}},
		{"max time", []string{"curl", "-s", "--max-time", "5", "https://example.com"}, nil, []string{"https://example.com"}},
		{"max time eq", []string{"curl", "-s", "--max-time=10.5", "https://example.com"}, nil, []string{"https://example.com"}},
		{"connect timeout", []string{"curl", "--connect-timeout", "2", "--connect-timeout=3", "https://example.com"}, nil, []string{"https://example.com"}},
		{"url flag", []string{"curl", "-s", "--url", "https://example.com/a"}, nil, []string{"https://example.com/a"}},
		{"headers", []string{"curl", "-H", "Accept: application/json", "--header", "User-Agent: pwnix", "-H", "Content-Type: application/json", "-H", "X-Request-ID: req-1", "https://example.com"}, nil, []string{"https://example.com"}},
		{"ipv6", []string{"curl", "https://[2001:db8::1]/path"}, nil, []string{"https://[2001:db8::1]/path"}},
		{"port", []string{"curl", "https://example.com:8443/x"}, nil, []string{"https://example.com:8443/x"}},
		{"punycode", []string{"curl", "https://xn--bcher-kva.example/"}, nil, []string{"https://xn--bcher-kva.example/"}},
		{"env", []string{"curl", "https://example.com"}, []EnvAssignment{{Name: "LC_ALL", Value: "C"}, {Name: "LANG", Value: "C"}}, []string{"https://example.com"}},
		{"flag after url", []string{"curl", "https://example.com", "-s"}, nil, []string{"https://example.com"}},
		{"post method", []string{"curl", "-X", "POST", "https://example.com/login"}, nil, []string{"https://example.com/login"}},
		{"request lowercase", []string{"curl", "--request", "put", "https://example.com/x"}, nil, []string{"https://example.com/x"}},
		{"data", []string{"curl", "-X", "POST", "-d", "user=admin'--", "https://example.com/login"}, nil, []string{"https://example.com/login"}},
		{"data-raw eq", []string{"curl", "--data-raw=a=1&b=2", "https://example.com"}, nil, []string{"https://example.com"}},
		{"data-binary json", []string{"curl", "-H", "Content-Type: application/json", "--data-binary", `{"q":"1 OR 1=1"}`, "https://example.com/api"}, nil, []string{"https://example.com/api"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vc := requireRuleValidateOK(t, rule, tc.argv, tc.env)
			if len(vc.Targets) != len(tc.targets) {
				t.Fatalf("targets = %#v, want %#v", vc.Targets, tc.targets)
			}
			for i := range tc.targets {
				if vc.Targets[i] != tc.targets[i] {
					t.Fatalf("targets = %#v, want %#v", vc.Targets, tc.targets)
				}
			}
		})
	}
}

func TestCurlRuleRejects(t *testing.T) {
	reg, _ := DefaultRegistry()
	rule, _ := reg.Lookup("curl")
	bad := [][]string{
		{"curl"},
		{"curl", ""},
		{"curl", "https://example.com", "https://other.example"},
		{"curl", "--url", "https://example.com", "https://other.example"},
		{"curl", "--url", "https://example.com", "--url", "https://other.example"},
		{"curl", "-X", "TRACE", "https://example.com"},
		{"curl", "-X", "CONNECT", "https://example.com"},
		{"curl", "--request", "FOO", "https://example.com"},
		{"curl", "-d", "@/etc/passwd", "https://example.com"},
		{"curl", "--data-binary", "@/work/shell.php", "https://example.com"},
		{"curl", "-F", "a=b", "https://example.com"},
		{"curl", "--form", "a=b", "https://example.com"},
		{"curl", "-T", "/work/input/x", "https://example.com"},
		{"curl", "--upload-file", "/work/input/x", "https://example.com"},
		{"curl", "-K", "/work/input/cfg", "https://example.com"},
		{"curl", "--config", "/work/input/cfg", "https://example.com"},
		{"curl", "-o", "/work/out/x", "https://example.com"},
		{"curl", "--output", "/work/out/x", "https://example.com"},
		{"curl", "--output-dir", "/work/out", "https://example.com"},
		{"curl", "-O", "https://example.com"},
		{"curl", "-L", "https://example.com"},
		{"curl", "--location", "https://example.com"},
		{"curl", "-x", "http://127.0.0.1:8080", "https://example.com"},
		{"curl", "--proxy", "http://127.0.0.1:8080", "https://example.com"},
		{"curl", "--preproxy", "http://127.0.0.1:8080", "https://example.com"},
		{"curl", "--resolve", "example.com:443:127.0.0.1", "https://example.com"},
		{"curl", "--connect-to", "example.com:443:127.0.0.1:443", "https://example.com"},
		{"curl", "-b", "c=1", "https://example.com"},
		{"curl", "-c", "/work/out/c", "https://example.com"},
		{"curl", "-u", "user:pass", "https://example.com"},
		{"curl", "--user", "user:pass", "https://example.com"},
		{"curl", "-E", "/work/input/cert.pem", "https://example.com"},
		{"curl", "--key", "/work/input/key.pem", "https://example.com"},
		{"curl", "file:///etc/passwd"},
		{"curl", "ftp://example.com/x"},
		{"curl", "http://user:pass@example.com/"},
		{"curl", "http://localhost/"},
		{"curl", "http://127.0.0.1/"},
		{"curl", "http://169.254.169.254/latest/meta-data/"},
		{"curl", "http://[::1]/"},
		{"curl", "http://example.com:0/"},
		{"curl", "http://example.com:70000/"},
		{"curl", "https://bücher.example/"},
		{"curl", "@/etc/passwd"},
		{"curl", "@https://example.com"},
		{"curl", "--", "https://example.com"},
		{"curl", "-", "https://example.com"},
		{"curl", "-sS", "https://example.com"},
		{"curl", "-v", "https://example.com"},
		{"curl", "--verbose", "https://example.com"},
		{"curl", "-h"},
		{"curl", "--help"},
		{"curl", "-H"},
		{"curl", "-H", ""},
		{"curl", "-H", "NoColon", "https://example.com"},
		{"curl", "-H", "Host: evil.example", "https://example.com"},
		{"curl", "-H", "Authorization: Bearer x", "https://example.com"},
		{"curl", "-H", "Cookie: a=b", "https://example.com"},
		{"curl", "-H", "Content-Length: 10", "https://example.com"},
		{"curl", "-H", "X-Forwarded-For: 127.0.0.1", "https://example.com"},
		{"curl", "-H", "X-Forwarded-Host: internal.example", "https://example.com"},
		{"curl", "-H", "X-Api-Key: value", "https://example.com"},
		{"curl", "-H", "X-HTTP-Method-Override: DELETE", "https://example.com"},
		{"curl", "-H", "x-http-method-override: PATCH", "https://example.com"},
		{"curl", "-H", "X-HTTP-Method: DELETE", "https://example.com"},
		{"curl", "-H", "X-Method-Override: DELETE", "https://example.com"},
		{"curl", "-H", "X-Original-Method: DELETE", "https://example.com"},
		{"curl", "-H", "X-Original-URL: /admin", "https://example.com"},
		{"curl", "-H", "X-Rewrite-URL: /admin", "https://example.com"},
		{"curl", "-H", "X-Override-URL: /admin", "https://example.com"},
		{"curl", "-H", "X-Original-Host: internal.example", "https://example.com"},
		{"curl", "-H", "X-Override-Host: internal.example", "https://example.com"},
		{"curl", "-H", "X-Rewrite-Host: internal.example", "https://example.com"},
		{"curl", "-H", "X-Host: internal.example", "https://example.com"},
		{"curl", "-H", "Forwarded: host=internal.example", "https://example.com"},
		{"curl", "-H", "  X-Original-URL : /admin", "https://example.com"},
		{"curl", "-H", "Accept: a\r\nb", "https://example.com"},
		{"curl", "-H", "@file", "https://example.com"},
		{"curl", "--max-time", "0", "https://example.com"},
		{"curl", "--max-time", "-1", "https://example.com"},
		{"curl", "--max-time", "abc", "https://example.com"},
		{"curl", "--max-time", "1;2", "https://example.com"},
		{"curl", "--max-time", "99999", "https://example.com"},
		{"curl", "--max-time=abc", "https://example.com"},
		{"curl", "--max-time="},
		{"curl", "--connect-timeout", "0", "https://example.com"},
		{"curl", "--url"},
		{"curl", "--url", ""},
		{"curl", "--head=1", "https://example.com"},
		{"curl", "--silent=true", "https://example.com"},
		{"curl", "-H", "X: {{PWNIX_CRED_PASSWORD}}", "https://example.com"},
		{"curl", "{{PWNIX_CRED_USER}}"},
	}
	for _, argv := range bad {
		t.Run(strings.Join(argv, " "), func(t *testing.T) {
			requireRuleValidateErr(t, rule, argv, nil)
		})
	}

	envCases := [][]EnvAssignment{
		{{Name: "PATH", Value: "/tmp"}},
		{{Name: "LD_PRELOAD", Value: "/tmp/x.so"}},
		{{Name: "LD_LIBRARY_PATH", Value: "/tmp"}},
		{{Name: "BASH_ENV", Value: "/tmp/x"}},
		{{Name: "ENV", Value: "/tmp/x"}},
		{{Name: "HOME", Value: "/root"}},
		{{Name: "IFS", Value: "x"}},
		{{Name: "SHELLOPTS", Value: "x"}},
		{{Name: "BASHOPTS", Value: "x"}},
		{{Name: "PS4", Value: "x"}},
		{{Name: "PWD", Value: "/"}},
		{{Name: "OLDPWD", Value: "/"}},
		{{Name: "CDPATH", Value: "/"}},
		{{Name: "GLOBIGNORE", Value: "*"}},
		{{Name: "LC_ALL", Value: "en_US.UTF-8"}},
		{{Name: "LANG", Value: "C.UTF-8"}},
		{{Name: "LC_ALL", Value: ""}},
		{{Name: "LC_ALL", Value: "C"}, {Name: "LC_ALL", Value: "C"}},
		{{Name: "lc_all", Value: "C"}},
	}
	for _, env := range envCases {
		requireRuleValidateErr(t, rule, []string{"curl", "https://example.com"}, env)
	}
}

func TestCurlTargetExtractionAmbiguity(t *testing.T) {
	reg, _ := DefaultRegistry()
	rule, _ := reg.Lookup("curl")
	if _, err := rule.ExtractTargets([]string{"curl", "https://a.example", "https://b.example"}); err == nil {
		t.Fatal("expected ambiguous multiple URL error")
	}
	if _, err := rule.ExtractTargets([]string{"curl", "--url", "https://a.example", "https://b.example"}); err == nil {
		t.Fatal("expected ambiguous positional+flag URL error")
	}
	vc := requireRuleValidateOK(t, rule, []string{"curl", "-H", "Accept: */*", "--url", "https://example.com/x"}, nil)
	if len(vc.Targets) != 1 || vc.Targets[0] != "https://example.com/x" {
		t.Fatalf("targets = %#v", vc.Targets)
	}
}

func TestOpensslRuleAllowed(t *testing.T) {
	reg, err := DefaultRegistry()
	if err != nil {
		t.Fatalf("DefaultRegistry: %v", err)
	}
	rule, _ := reg.Lookup("openssl")
	cases := []struct {
		name    string
		argv    []string
		env     []EnvAssignment
		targets []string
		mode    string
	}{
		{"x509 inspect", []string{"openssl", "x509", "-in", "/work/input/cert.pem", "-noout", "-subject", "-issuer", "-serial", "-dates", "-fingerprint", "-hash", "-modulus", "-pubkey", "-text"}, nil, nil, NetworkOffline},
		{"x509 checkend", []string{"openssl", "x509", "-in", "/work/input/cert.pem", "-checkend", "3600", "-noout"}, nil, nil, NetworkOffline},
		{"x509 env", []string{"openssl", "x509", "-in", "/work/input/cert.pem", "-noout"}, []EnvAssignment{{Name: "LC_ALL", Value: "C"}}, nil, NetworkOffline},
		{"s_client basic", []string{"openssl", "s_client", "-connect", "example.com:443"}, nil, []string{"example.com:443"}, NetworkGateway},
		{"s_client flags", []string{"openssl", "s_client", "-connect", "example.com:443", "-servername", "example.com", "-brief", "-showcerts", "-verify_return_error", "-tls1_2"}, nil, []string{"example.com:443"}, NetworkGateway},
		{"s_client tls13", []string{"openssl", "s_client", "-connect", "example.com:8443", "-tls1_3"}, nil, []string{"example.com:8443"}, NetworkGateway},
		{"s_client ipv6", []string{"openssl", "s_client", "-connect", "[2001:db8::1]:443"}, nil, []string{"[2001:db8::1]:443"}, NetworkGateway},
		{"s_client ipv4", []string{"openssl", "s_client", "-connect", "192.0.2.10:443"}, nil, []string{"192.0.2.10:443"}, NetworkGateway},
		{"s_client servername other", []string{"openssl", "s_client", "-connect", "192.0.2.10:443", "-servername", "example.com"}, nil, []string{"192.0.2.10:443"}, NetworkGateway},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vc := requireRuleValidateOK(t, rule, tc.argv, tc.env)
			if vc.NetworkMode != tc.mode {
				t.Fatalf("ValidatedCommand.NetworkMode = %q, want %q", vc.NetworkMode, tc.mode)
			}
			if len(vc.Targets) != len(tc.targets) {
				t.Fatalf("targets = %#v, want %#v", vc.Targets, tc.targets)
			}
			for i := range tc.targets {
				if vc.Targets[i] != tc.targets[i] {
					t.Fatalf("targets = %#v, want %#v", vc.Targets, tc.targets)
				}
			}
		})
	}
}

func TestOpensslRuleRejects(t *testing.T) {
	reg, _ := DefaultRegistry()
	rule, _ := reg.Lookup("openssl")
	bad := [][]string{
		{"openssl"},
		{"openssl", "version"},
		{"openssl", "genrsa", "2048"},
		{"openssl", "req", "-new"},
		{"openssl", "s_server", "-accept", "443"},
		{"openssl", "-engine", "dynamic", "x509"},
		{"openssl", "x509"},
		{"openssl", "x509", "-noout"},
		{"openssl", "x509", "-in"},
		{"openssl", "x509", "-in", "/etc/passwd"},
		{"openssl", "x509", "-in", "/work/out/cert.pem"},
		{"openssl", "x509", "-in", "/work/input/../etc/passwd"},
		{"openssl", "x509", "-in", "/work/input/a/b"},
		{"openssl", "x509", "-in", "/work/input/.hidden"},
		{"openssl", "x509", "-in", "/work/input/cert.pem", "-out", "/work/out/cert.pem"},
		{"openssl", "x509", "-in", "/work/input/cert.pem", "-out", "/etc/x"},
		{"openssl", "x509", "-in", "/work/input/cert.pem", "-CAfile", "/work/input/ca.pem"},
		{"openssl", "x509", "-in", "/work/input/cert.pem", "-CAfile", "/etc/passwd"},
		{"openssl", "x509", "-in", "/work/input/cert.pem", "-CApath", "/etc/ssl"},
		{"openssl", "x509", "-in", "/work/input/cert.pem", "-engine", "dynamic"},
		{"openssl", "x509", "-in", "/work/input/cert.pem", "-provider", "legacy"},
		{"openssl", "x509", "-in", "/work/input/cert.pem", "-passin", "pass:x"},
		{"openssl", "x509", "-in", "/work/input/cert.pem", "-passout", "pass:x"},
		{"openssl", "x509", "-in", "/work/input/cert.pem", "-checkend", "-1"},
		{"openssl", "x509", "-in", "/work/input/cert.pem", "-checkend", "abc"},
		{"openssl", "x509", "-in", "/work/input/cert.pem", "-noout", "extra"},
		{"openssl", "x509", "-in", "/work/input/cert.pem", "-noout", "--"},
		{"openssl", "x509", "-in", "/work/input/cert.pem", "-unknown"},
		{"openssl", "x509", "-in", "/work/input/cert.pem", "-in", "/work/input/other.pem"},
		{"openssl", "x509", "-in=/work/input/cert.pem"},
		{"openssl", "x509", "-in", "/work/input/cert.pem", "-noout", "-noout"},
		{"openssl", "s_client"},
		{"openssl", "s_client", "-connect"},
		{"openssl", "s_client", "-connect", ""},
		{"openssl", "s_client", "-connect", "example.com"},
		{"openssl", "s_client", "-connect", "example.com:0"},
		{"openssl", "s_client", "-connect", "example.com:70000"},
		{"openssl", "s_client", "-connect", "user@example.com:443"},
		{"openssl", "s_client", "-connect", "https://example.com:443"},
		{"openssl", "s_client", "-connect", "file:///etc/passwd"},
		{"openssl", "s_client", "-connect", "localhost:443"},
		{"openssl", "s_client", "-connect", "127.0.0.1:443"},
		{"openssl", "s_client", "-connect", "169.254.169.254:443"},
		{"openssl", "s_client", "-connect", "192.0.2.0/24:443"},
		{"openssl", "s_client", "-connect", "example.com:443", "-connect", "example.com:444"},
		{"openssl", "s_client", "-connect", "example.com:443", "-servername", "bad host"},
		{"openssl", "s_client", "-connect", "example.com:443", "-servername", "127.0.0.1"},
		{"openssl", "s_client", "-connect", "example.com:443", "-servername", ""},
		{"openssl", "s_client", "-connect", "example.com:443", "-key", "/work/input/key.pem"},
		{"openssl", "s_client", "-connect", "example.com:443", "-cert", "/work/input/cert.pem"},
		{"openssl", "s_client", "-connect", "example.com:443", "-pass", "pass:x"},
		{"openssl", "s_client", "-connect", "example.com:443", "-engine", "dynamic"},
		{"openssl", "s_client", "-connect", "example.com:443", "-provider", "legacy"},
		{"openssl", "s_client", "-connect", "example.com:443", "-out", "/work/out/x"},
		{"openssl", "s_client", "-connect", "example.com:443", "-quiet"},
		{"openssl", "s_client", "-connect", "example.com:443", "-proxy", "http://127.0.0.1:8080"},
		{"openssl", "s_client", "-connect", "example.com:443", "-starttls", "smtp"},
		{"openssl", "s_client", "-connect", "example.com:443", "-verify", "1"},
		{"openssl", "s_client", "-connect", "example.com:443", "-CAfile", "/work/input/ca.pem"},
		{"openssl", "s_client", "-connect", "example.com:443", "-tls1_2", "-tls1_3"},
		{"openssl", "s_client", "-connect", "example.com:443", "-tls1"},
		{"openssl", "s_client", "-connect=example.com:443"},
		{"openssl", "s_client", "-connect", "example.com:443", "extra"},
		{"openssl", "s_client", "-connect", "example.com:443", "--"},
	}
	for _, argv := range bad {
		t.Run(strings.Join(argv, " "), func(t *testing.T) {
			requireRuleValidateErr(t, rule, argv, nil)
		})
	}
	requireRuleValidateErr(t, rule, []string{"openssl", "x509", "-in", "/work/input/cert.pem", "-noout"}, []EnvAssignment{{Name: "PATH", Value: "/tmp"}})
}

func TestTargetParsing(t *testing.T) {
	good := []struct {
		raw    string
		kind   string
		host   string
		ip     string
		port   int
		scheme string
		canon  string
	}{
		{"https://example.com/path", "url", "example.com", "", 443, "https", "https://example.com/path"},
		{"http://example.com:8080/x?y=1", "url", "example.com", "", 8080, "http", "http://example.com:8080/x?y=1"},
		{"https://[2001:db8::1]/", "url", "2001:db8::1", "2001:db8::1", 443, "https", "https://[2001:db8::1]/"},
		{"http://192.0.2.10:80/", "url", "192.0.2.10", "192.0.2.10", 80, "http", "http://192.0.2.10:80/"},
		{"example.com:443", "host", "example.com", "", 443, "", "example.com:443"},
		{"192.0.2.10:443", "host", "192.0.2.10", "192.0.2.10", 443, "", "192.0.2.10:443"},
		{"[2001:db8::1]:8443", "host", "2001:db8::1", "2001:db8::1", 8443, "", "[2001:db8::1]:8443"},
	}
	for _, tc := range good {
		got, err := ParseTarget(tc.raw)
		if err != nil {
			t.Fatalf("ParseTarget(%q): %v", tc.raw, err)
		}
		if got.Kind != tc.kind || got.Host != tc.host || got.IP != tc.ip || got.Port != tc.port || got.Scheme != tc.scheme || got.Raw != tc.canon {
			t.Fatalf("ParseTarget(%q) = %#v, want kind=%s host=%s ip=%s port=%d scheme=%s raw=%s", tc.raw, got, tc.kind, tc.host, tc.ip, tc.port, tc.scheme, tc.canon)
		}
	}
	bad := []string{
		"", " ", "example.com", "https://user:pass@example.com/", "https://user@example.com/",
		"https://localhost/", "https://127.0.0.1/", "https://169.254.169.254/", "https://[::1]/",
		"https://bücher.example/", "file:///etc/passwd", "ftp://example.com/",
		"192.0.2.0/24", "10.0.0.0/8", "192.0.2.0/24:443", "example.com:0", "example.com:70000",
		"example.com:abc", "user@example.com:443", "example.com:443:extra", "localhost:443", "127.0.0.1:443", "169.254.169.254:443",
		"[2001:db8::1]", "example.com:", ":443", "example .com:443", "example.com:443 ",
	}
	for _, raw := range bad {
		if got, err := ParseTarget(raw); err == nil {
			t.Fatalf("ParseTarget(%q) = %#v, want error", raw, got)
		}
	}
}

func TestSafeRedirectAndEnvValidation(t *testing.T) {
	good := []Redirect{
		{Fd: 1, Op: ">", Target: "/dev/null"},
		{Fd: 1, Op: ">>", Target: "/dev/null"},
		{Fd: 1, Op: ">", Target: "/work/out/result.txt"},
		{Fd: 1, Op: ">>", Target: "/work/out/a_b-c.1"},
	}
	for _, r := range good {
		got, err := SafeRedirectFor(r)
		if err != nil {
			t.Fatalf("SafeRedirectFor(%#v): %v", r, err)
		}
		if got.Fd != 1 || got.Op != r.Op || got.Target != r.Target {
			t.Fatalf("SafeRedirectFor(%#v) = %#v", r, got)
		}
	}
	bad := []Redirect{
		{Fd: 2, Op: ">", Target: "/work/out/x"},
		{Fd: 1, Op: "<", Target: "/work/out/x"},
		{Fd: 1, Op: ">", Target: ""},
		{Fd: 1, Op: ">", Target: "/etc/passwd"},
		{Fd: 1, Op: ">", Target: "/work/out/"},
		{Fd: 1, Op: ">", Target: "/work/out/../plan.json"},
		{Fd: 1, Op: ">", Target: "/work/out/a/b"},
		{Fd: 1, Op: ">", Target: "/work/out/.hidden"},
		{Fd: 1, Op: ">", Target: "/work/out/a..b"},
		{Fd: 1, Op: ">", Target: "/work/plan.json"},
		{Fd: 1, Op: ">", Target: "/work/input/x"},
		{Fd: 1, Op: ">", Target: "/proc/self/environ"},
		{Fd: 1, Op: ">", Target: "/dev/zero"},
		{Fd: 1, Op: ">", Target: "/work/out/a b"},
		{Fd: 1, Op: ">", Target: "/work/out/" + strings.Repeat("a", 65)},
	}
	for _, r := range bad {
		if got, err := SafeRedirectFor(r); err == nil {
			t.Fatalf("SafeRedirectFor(%#v) = %#v, want error", r, got)
		}
	}

	if err := ValidateEnv(nil); err != nil {
		t.Fatalf("ValidateEnv(nil): %v", err)
	}
	if err := ValidateEnv([]EnvAssignment{{Name: "LC_ALL", Value: "C"}, {Name: "LANG", Value: "C"}}); err != nil {
		t.Fatalf("ValidateEnv allowed: %v", err)
	}
	if err := ValidateEnv([]EnvAssignment{{Name: "PATH", Value: "/bin"}}); err == nil {
		t.Fatal("ValidateEnv accepted PATH")
	}
}

func TestSecretBearingDetection(t *testing.T) {
	secretInputs := []string{
		"Authorization: Bearer OPERATOR_SECRET_SENTINEL",
		"curl -H 'X-Api-Key: OPERATOR_SECRET_SENTINEL'",
		"https://user:pass@example.com",
		"https://example.com/?token=abc",
		"password=hunter2",
		"AKIAABCDEFGHIJKLMNOP",
		"-----BEGIN PRIVATE KEY-----",
	}
	for _, s := range secretInputs {
		if !ContainsSecretBearingValue(s) {
			t.Fatalf("ContainsSecretBearingValue(%q) = false, want true", s)
		}
	}
	safe := []string{
		"curl -s https://example.com/path",
		"openssl s_client -connect example.com:443",
		"Accept: application/json",
		"User-Agent: pwnix",
		"/work/out/report.txt",
	}
	for _, s := range safe {
		if ContainsSecretBearingValue(s) {
			t.Fatalf("ContainsSecretBearingValue(%q) = true, want false", s)
		}
	}
}
