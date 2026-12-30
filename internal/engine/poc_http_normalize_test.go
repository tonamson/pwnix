package engine

import (
	"strings"
	"testing"
)

func TestNormalizeHTTPPOCToCurlConfig(t *testing.T) {
	cases := []struct {
		name   string
		in     string
		want   []string // substrings that must be present
		absent []string // substrings that must NOT be present
	}{
		{
			name: "shell curl GET placeholder",
			in:   `curl -sS '{{PWNIX_POC_TARGET}}/ftp/acquisitions.md'`,
			want: []string{`url = "{{PWNIX_POC_TARGET}}/ftp/acquisitions.md"`},
			// must not keep the shell command form the executor can't read
			absent: []string{"curl -sS", "'"},
		},
		{
			name:   "already curl-config untouched",
			in:     `url = "{{PWNIX_POC_TARGET}}/x"`,
			want:   []string{`url = "{{PWNIX_POC_TARGET}}/x"`},
			absent: []string{"request ="},
		},
		{
			name: "POST with header and data",
			in:   `curl -X POST -H 'Content-Type: application/json' -d '{"q":"1"}' "{{PWNIX_POC_TARGET}}/rest/user/login"`,
			want: []string{
				`url = "{{PWNIX_POC_TARGET}}/rest/user/login"`,
				`request = "POST"`,
				`header = "Content-Type: application/json"`,
				`data = "{\"q\":\"1\"}"`,
			},
		},
		{
			name:   "non-curl left as-is",
			in:     `echo hi`,
			want:   []string{"echo hi"},
			absent: []string{"url ="},
		},
		{
			name: "full http url",
			in:   `curl http://172.31.240.10:3000/metrics`,
			want: []string{`url = "http://172.31.240.10:3000/metrics"`},
		},
		{
			name:   "raw GET request line",
			in:     `GET {{PWNIX_POC_TARGET}}/ftp/acquisitions.md`,
			want:   []string{`url = "{{PWNIX_POC_TARGET}}/ftp/acquisitions.md"`},
			absent: []string{"GET {{", "request ="},
		},
		{
			name: "raw POST request line with version",
			in:   `POST {{PWNIX_POC_TARGET}}/rest/user/login HTTP/1.1`,
			want: []string{`url = "{{PWNIX_POC_TARGET}}/rest/user/login"`, `request = "POST"`},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := normalizeHTTPPOCToCurlConfig(c.in)
			for _, w := range c.want {
				if !strings.Contains(got, w) {
					t.Fatalf("missing %q in:\n%s", w, got)
				}
			}
			for _, a := range c.absent {
				if strings.Contains(got, a) {
					t.Fatalf("unexpected %q in:\n%s", a, got)
				}
			}
		})
	}
}
