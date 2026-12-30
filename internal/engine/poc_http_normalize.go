package engine

import (
	"fmt"
	"strings"
)

// normalizeHTTPPOCToCurlConfig converts an agent-authored http PoC into the
// curl --config format the sandbox executor expects. The executor runs
// `curl -sS -o - -w %{http_code} --max-time N --config poc.http`, so poc.http
// must be a curl config file (one `name = "value"` directive per line), e.g.
// `url = "{{PWNIX_POC_TARGET}}/path"`. Agents commonly author a shell command
// like `curl -sS '{{PWNIX_POC_TARGET}}/path'` instead, which curl cannot read
// as a config (exit 26), so the deterministic replay never reaches the target.
//
// A script already in config form (has a `url =` directive) is returned
// unchanged. A shell `curl ...` one-liner is rewritten. Anything else is left
// as-is for best effort.
//
// ponytail: handles GET/POST curl one-liners (url, -X/--request, -H/--header,
// -d/--data*). shellSplit respects single/double quotes but not backslash
// escaping; upgrade only if agents emit escaped quotes inside arguments.
func normalizeHTTPPOCToCurlConfig(script string) string {
	s := strings.TrimSpace(script)
	if s == "" {
		return script
	}
	// Already a curl config? Trust an existing `url =` directive.
	for _, ln := range strings.Split(s, "\n") {
		t := strings.TrimSpace(ln)
		if (t == "url" || strings.HasPrefix(t, "url ") || strings.HasPrefix(t, "url=")) && strings.Contains(t, "=") {
			return script
		}
	}
	s = strings.ReplaceAll(s, "\\\n", " ")
	toks := shellSplit(s)
	if len(toks) == 0 {
		return script
	}
	var url, method, data string
	var headers []string
	switch {
	case strings.EqualFold(toks[0], "curl"):
		// Shell curl command: `curl -sS -X POST -H '...' -d '...' '<url>'`.
		for i := 1; i < len(toks); i++ {
			tk := toks[i]
			switch {
			case tk == "-X" || tk == "--request":
				if i+1 < len(toks) {
					method = toks[i+1]
					i++
				}
			case tk == "-H" || tk == "--header":
				if i+1 < len(toks) {
					headers = append(headers, toks[i+1])
					i++
				}
			case tk == "-d" || tk == "--data" || tk == "--data-raw" || tk == "--data-binary":
				if i+1 < len(toks) {
					data = toks[i+1]
					i++
				}
			case strings.HasPrefix(tk, "-"):
				// Skip other flags (combined short flags like -sS carry no value).
			default:
				if url == "" && isPOCURL(tk) {
					url = tk
				}
			}
		}
	case isHTTPMethod(toks[0]):
		// Raw request line: `GET <url> [HTTP/1.1]`.
		if m := strings.ToUpper(toks[0]); m != "GET" {
			method = m
		}
		for _, tk := range toks[1:] {
			if isPOCURL(tk) {
				url = tk
				break
			}
		}
	default:
		return script
	}
	if url == "" {
		return script
	}
	var b strings.Builder
	fmt.Fprintf(&b, "url = %q\n", url)
	if method != "" {
		fmt.Fprintf(&b, "request = %q\n", method)
	}
	for _, h := range headers {
		fmt.Fprintf(&b, "header = %q\n", h)
	}
	if data != "" {
		fmt.Fprintf(&b, "data = %q\n", data)
	}
	return b.String()
}

func isPOCURL(tk string) bool {
	return strings.Contains(tk, "://") || strings.Contains(tk, "{{PWNIX_POC_TARGET}}")
}

func isHTTPMethod(tk string) bool {
	switch strings.ToUpper(tk) {
	case "GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE":
		return true
	}
	return false
}

// shellSplit tokenizes a command line, honoring single and double quotes and
// stripping them from the tokens. It does not interpret backslash escapes.
func shellSplit(s string) []string {
	var toks []string
	var cur strings.Builder
	inSingle, inDouble, has := false, false, false
	flush := func() {
		if has {
			toks = append(toks, cur.String())
			cur.Reset()
			has = false
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inSingle:
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
			has = true
		case inDouble:
			if c == '"' {
				inDouble = false
			} else {
				cur.WriteByte(c)
			}
			has = true
		case c == '\'':
			inSingle = true
			has = true
		case c == '"':
			inDouble = true
			has = true
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			flush()
		default:
			cur.WriteByte(c)
			has = true
		}
	}
	flush()
	return toks
}
