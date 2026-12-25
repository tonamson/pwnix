package toolexec

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// M8 Task 3 recon passive/probe/crawl parsers. Registered by parser name in
// init() and dispatched through the shared parser registry.
const (
	reconParserSubfinder = "subfinder-jsonl"
	reconParserDNSX      = "dnsx-jsonl"
	reconParserHTTPX     = "httpx-jsonl"
	reconParserKatana    = "katana-jsonl"
	reconParserGAU       = "gau-jsonl"

	reconJSONLMaxLineBytes = 256 * 1024

	reconMaxSubfinderHosts  = 2000
	reconMaxDNSXRecords     = 2000
	reconMaxHTTPXResults    = 500
	reconMaxKatanaEndpoints = 5000
	reconMaxGAUURLs         = 5000
)

func init() {
	mustRegisterReconPassiveParser(reconParserSubfinder, parseSubfinderJSONL)
	mustRegisterReconPassiveParser(reconParserDNSX, parseDNSXJSONL)
	mustRegisterReconPassiveParser(reconParserHTTPX, parseHTTPXJSONL)
	mustRegisterReconPassiveParser(reconParserKatana, parseKatanaJSONL)
	mustRegisterReconPassiveParser(reconParserGAU, parseGAUJSONL)
}

func mustRegisterReconPassiveParser(name string, fn ParserFunc) {
	if err := RegisterParser(name, fn); err != nil {
		panic(fmt.Sprintf("toolexec: register recon parser %s: %v", name, err))
	}
}

// iterateReconJSONL walks newline-delimited JSON objects, skipping blank and
// malformed lines and lines longer than maxLineBytes. fn returns false to stop
// early (limit reached). It reports how many structurally valid JSON objects
// were seen and whether iteration stopped early.
func iterateReconJSONL(input []byte, fn func(map[string]any) bool) (int, bool) {
	valid := 0
	for _, rawLine := range bytes.Split(input, []byte("\n")) {
		line := bytes.TrimSpace(rawLine)
		if len(line) == 0 || len(line) > reconJSONLMaxLineBytes {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal(line, &obj); err != nil || obj == nil {
			continue
		}
		valid++
		if !fn(obj) {
			return valid, true
		}
	}
	return valid, false
}

func reconAnyString(v any) string {
	s, _ := v.(string)
	return s
}

func reconAnyStrings(v any) []string {
	switch typed := v.(type) {
	case string:
		return []string{typed}
	case []any:
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return append([]string(nil), typed...)
	default:
		return nil
	}
}

func marshalReconParserOutput(out any) (string, bool) {
	encoded, err := json.Marshal(out)
	if err != nil {
		return "", false
	}
	return string(encoded), true
}

func normalizeReconHost(raw string) string {
	host := strings.ToLower(strings.TrimSuffix(cleanParsedText(raw, 253), "."))
	if host == "" || len(host) > 253 || strings.HasPrefix(host, "-") {
		return ""
	}
	for _, c := range host {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
			return ""
		}
	}
	return host
}

func normalizeReconURL(raw string, maxRunes int) string {
	u := cleanParsedText(raw, maxRunes)
	if u == "" {
		return ""
	}
	lower := strings.ToLower(u)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return ""
	}
	return u
}

type subfinderHostResult struct {
	Host   string `json:"host"`
	Source string `json:"source"`
}

type subfinderParserOutput struct {
	Parser    string                `json:"parser"`
	Hosts     []subfinderHostResult `json:"hosts"`
	Truncated bool                  `json:"truncated"`
}

func parseSubfinderJSONL(input []byte, _ int) (string, bool) {
	out := subfinderParserOutput{Parser: reconParserSubfinder, Hosts: []subfinderHostResult{}}
	seen := map[string]bool{}
	valid, stopped := iterateReconJSONL(input, func(obj map[string]any) bool {
		host := normalizeReconHost(reconAnyString(obj["host"]))
		if host == "" || seen[host] {
			return true
		}
		seen[host] = true
		source := cleanParsedText(reconAnyString(obj["source"]), 64)
		out.Hosts = append(out.Hosts, subfinderHostResult{Host: host, Source: source})
		if len(out.Hosts) >= reconMaxSubfinderHosts {
			out.Truncated = true
			return false
		}
		return true
	})
	if valid == 0 || len(out.Hosts) == 0 {
		return "", false
	}
	if stopped {
		out.Truncated = true
	}
	return marshalReconParserOutput(out)
}

type dnsxRecordResult struct {
	Domain string `json:"domain"`
	Type   string `json:"type"`
	Value  string `json:"value"`
}

type dnsxParserOutput struct {
	Parser    string             `json:"parser"`
	Records   []dnsxRecordResult `json:"records"`
	Truncated bool               `json:"truncated"`
}

func parseDNSXJSONL(input []byte, _ int) (string, bool) {
	out := dnsxParserOutput{Parser: reconParserDNSX, Records: []dnsxRecordResult{}}
	seen := map[string]bool{}
	typeKeys := []struct {
		key  string
		kind string
	}{
		{"a", "A"},
		{"aaaa", "AAAA"},
		{"cname", "CNAME"},
		{"mx", "MX"},
		{"txt", "TXT"},
		{"ns", "NS"},
	}
	addRecord := func(domain, typ, value string) bool {
		domain = normalizeReconHost(domain)
		typ = strings.ToUpper(cleanParsedText(typ, 16))
		value = cleanParsedText(value, 512)
		if domain == "" || typ == "" || value == "" {
			return true
		}
		key := domain + "|" + typ + "|" + value
		if seen[key] {
			return true
		}
		seen[key] = true
		out.Records = append(out.Records, dnsxRecordResult{Domain: domain, Type: typ, Value: value})
		if len(out.Records) >= reconMaxDNSXRecords {
			out.Truncated = true
			return false
		}
		return true
	}
	valid, stopped := iterateReconJSONL(input, func(obj map[string]any) bool {
		domain := reconAnyString(obj["host"])
		for _, tk := range typeKeys {
			for _, value := range reconAnyStrings(obj[tk.key]) {
				if !addRecord(domain, tk.kind, value) {
					return false
				}
			}
		}
		// Some dnsx jsonl shapes carry explicit type/value fields.
		if typ := reconAnyString(obj["type"]); typ != "" {
			for _, value := range reconAnyStrings(obj["value"]) {
				if !addRecord(domain, typ, value) {
					return false
				}
			}
		}
		return true
	})
	if valid == 0 || len(out.Records) == 0 {
		return "", false
	}
	if stopped {
		out.Truncated = true
	}
	return marshalReconParserOutput(out)
}

type httpxResult struct {
	URL      string   `json:"url"`
	Status   int      `json:"status"`
	Title    string   `json:"title"`
	Tech     []string `json:"tech"`
	TLS      bool     `json:"tls"`
	Redirect string   `json:"redirect"`
}

type httpxParserOutput struct {
	Parser    string        `json:"parser"`
	Results   []httpxResult `json:"results"`
	Truncated bool          `json:"truncated"`
}

func reconTLSValue(raw any) bool {
	switch typed := raw.(type) {
	case nil:
		return false
	case bool:
		return typed
	case string:
		t := strings.TrimSpace(strings.ToLower(typed))
		return t != "" && t != "false" && t != "null"
	default:
		return true
	}
}

func parseHTTPXJSONL(input []byte, _ int) (string, bool) {
	out := httpxParserOutput{Parser: reconParserHTTPX, Results: []httpxResult{}}
	seen := map[string]bool{}
	valid, stopped := iterateReconJSONL(input, func(obj map[string]any) bool {
		u := normalizeReconURL(reconAnyString(obj["url"]), 2048)
		if u == "" || seen[u] {
			return true
		}
		seen[u] = true
		status := 0
		switch typed := obj["status_code"].(type) {
		case float64:
			status = int(typed)
		case json.Number:
			if n, err := typed.Int64(); err == nil {
				status = int(n)
			}
		}
		title := cleanParsedText(reconAnyString(obj["title"]), 512)
		tech := cleanStringList(reconAnyStrings(obj["tech"]), 50, 64)
		if tech == nil {
			tech = []string{}
		}
		redirect := cleanParsedText(reconAnyString(obj["location"]), 1024)
		out.Results = append(out.Results, httpxResult{
			URL:      u,
			Status:   status,
			Title:    title,
			Tech:     tech,
			TLS:      reconTLSValue(obj["tls"]),
			Redirect: redirect,
		})
		if len(out.Results) >= reconMaxHTTPXResults {
			out.Truncated = true
			return false
		}
		return true
	})
	if valid == 0 || len(out.Results) == 0 {
		return "", false
	}
	if stopped {
		out.Truncated = true
	}
	return marshalReconParserOutput(out)
}

type katanaParserOutput struct {
	Parser    string   `json:"parser"`
	Endpoints []string `json:"endpoints"`
	Truncated bool     `json:"truncated"`
}

func parseKatanaJSONL(input []byte, _ int) (string, bool) {
	out := katanaParserOutput{Parser: reconParserKatana, Endpoints: []string{}}
	seen := map[string]bool{}
	valid, stopped := iterateReconJSONL(input, func(obj map[string]any) bool {
		raw := reconAnyString(obj["endpoint"])
		if raw == "" {
			if req, ok := obj["request"].(map[string]any); ok {
				raw = reconAnyString(req["endpoint"])
			}
		}
		endpoint := normalizeReconURL(raw, 2048)
		if endpoint == "" || seen[endpoint] {
			return true
		}
		seen[endpoint] = true
		out.Endpoints = append(out.Endpoints, endpoint)
		if len(out.Endpoints) >= reconMaxKatanaEndpoints {
			out.Truncated = true
			return false
		}
		return true
	})
	if valid == 0 || len(out.Endpoints) == 0 {
		return "", false
	}
	if stopped {
		out.Truncated = true
	}
	return marshalReconParserOutput(out)
}

type gauURLResult struct {
	URL    string `json:"url"`
	Source string `json:"source"`
}

type gauParserOutput struct {
	Parser    string         `json:"parser"`
	URLs      []gauURLResult `json:"urls"`
	Truncated bool           `json:"truncated"`
}

func parseGAUJSONL(input []byte, _ int) (string, bool) {
	out := gauParserOutput{Parser: reconParserGAU, URLs: []gauURLResult{}}
	seen := map[string]bool{}
	valid, stopped := iterateReconJSONL(input, func(obj map[string]any) bool {
		u := normalizeReconURL(reconAnyString(obj["url"]), 2048)
		if u == "" || seen[u] {
			return true
		}
		seen[u] = true
		source := cleanParsedText(reconAnyString(obj["source"]), 64)
		out.URLs = append(out.URLs, gauURLResult{URL: u, Source: source})
		if len(out.URLs) >= reconMaxGAUURLs {
			out.Truncated = true
			return false
		}
		return true
	})
	if valid == 0 || len(out.URLs) == 0 {
		return "", false
	}
	if stopped {
		out.Truncated = true
	}
	return marshalReconParserOutput(out)
}
