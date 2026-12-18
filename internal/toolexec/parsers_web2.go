package toolexec

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"rtresearch/internal/toolcatalog"
)

const (
	web2ParserMaxInputBytes = 4 << 20
	web2SnippetSampleBytes  = 4096
	web2SnippetMaxRunes     = 512
	maxNaabuResults         = 500
	maxNiktoHosts           = 50
	maxNiktoVulnerabilities = 200
	maxGitleaksFindings     = 200
	maxTrufflehogFindings   = 200
)

func init() {
	registerWeb2Parser("naabu-jsonl", func(input []byte, maxBytes int) (string, bool) {
		return parseNaabuJSONL(input, maxBytes), true
	})
	registerWeb2Parser("nikto-json", func(input []byte, maxBytes int) (string, bool) {
		return parseNiktoJSON(input, maxBytes), true
	})
	registerWeb2Parser("gitleaks-json", func(input []byte, maxBytes int) (string, bool) {
		return parseGitleaksJSON(input, maxBytes), true
	})
	registerWeb2Parser("trufflehog-jsonl", func(input []byte, maxBytes int) (string, bool) {
		return parseTrufflehogJSONL(input, maxBytes), true
	})
	if err := RegisterFileParser("nikto_scan", parseNiktoFiles); err != nil {
		panic(fmt.Sprintf("toolexec: register nikto file parser: %v", err))
	}
	if err := RegisterFileParser("gitleaks_scan", parseGitleaksFiles); err != nil {
		panic(fmt.Sprintf("toolexec: register gitleaks file parser: %v", err))
	}
	if err := RegisterCollectFiles("nikto_scan", func(m toolcatalog.Manifest, _ map[string]any) ([]string, error) {
		if m.Name != "nikto_scan" {
			return nil, fmt.Errorf("toolexec: collect resolver mismatch for %q", m.Name)
		}
		return []string{"/work/out/nikto.json"}, nil
	}); err != nil {
		panic(fmt.Sprintf("toolexec: register nikto collect files: %v", err))
	}
	if err := RegisterCollectFiles("gitleaks_scan", func(m toolcatalog.Manifest, _ map[string]any) ([]string, error) {
		if m.Name != "gitleaks_scan" {
			return nil, fmt.Errorf("toolexec: collect resolver mismatch for %q", m.Name)
		}
		return []string{"/work/out/gitleaks.json"}, nil
	}); err != nil {
		panic(fmt.Sprintf("toolexec: register gitleaks collect files: %v", err))
	}
}

func registerWeb2Parser(name string, fn ParserFunc) {
	if err := RegisterParser(name, fn); err != nil {
		panic(fmt.Sprintf("toolexec: register web2 parser %s: %v", name, err))
	}
}

// web2Fallback returns a bounded, valid JSON object with a sanitized and
// redacted snippet for malformed/oversized tool output. Raw output is never
// echoed unredacted.
func web2Fallback(parser string, input []byte, maxBytes int) string {
	sample := input
	if len(sample) > web2SnippetSampleBytes {
		sample = sample[:web2SnippetSampleBytes]
	}
	snippet := cleanParsedText(string(sample), web2SnippetMaxRunes)
	payload := map[string]any{
		"parser":    parser,
		"malformed": true,
		"truncated": true,
		"snippet":   snippet,
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return `{"malformed":true,"truncated":true}`
	}
	out := string(encoded)
	if maxBytes > 0 && len(out) > maxBytes {
		// Shrink the snippet until the fallback fits the requested bound.
		for len(snippet) > 0 {
			runes := []rune(snippet)
			if len(runes) <= 1 {
				break
			}
			runes = runes[:len(runes)/2]
			snippet = string(runes)
			payload["snippet"] = snippet
			if b, err := json.Marshal(payload); err == nil {
				out = string(b)
				if len(out) <= maxBytes {
					return out
				}
			}
		}
		payload["snippet"] = ""
		if b, err := json.Marshal(payload); err == nil {
			out = string(b)
			if len(out) <= maxBytes {
				return out
			}
		}
		return boundedPartialJSON(parser, out, maxBytes)
	}
	return out
}

func web2EncodeJSON(parser string, v any, maxBytes int) string {
	encoded, err := json.Marshal(v)
	if err != nil {
		return `{"malformed":true,"truncated":true}`
	}
	out := string(encoded)
	if maxBytes > 0 && len(out) > maxBytes {
		return boundedPartialJSON(parser, out, maxBytes)
	}
	return out
}

func cleanWeb2Int(raw string) int {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 12 {
		return 0
	}
	for _, r := range raw {
		if r < '0' || r > '9' {
			return 0
		}
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func cleanWeb2RawText(raw json.RawMessage, maxRunes int) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		return cleanParsedText(s, maxRunes)
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return cleanParsedText(string(trimmed), maxRunes)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return cleanParsedText(string(trimmed), maxRunes)
	}
	compact, err := json.Marshal(v)
	if err != nil {
		return cleanParsedText(string(trimmed), maxRunes)
	}
	return cleanParsedText(string(compact), maxRunes)
}

// ---------------------------------------------------------------------------
// naabu JSONL
// ---------------------------------------------------------------------------

type web2NaabuResult struct {
	IP        string `json:"ip"`
	Port      int    `json:"port"`
	Protocol  string `json:"protocol"`
	TLS       bool   `json:"tls"`
	Timestamp string `json:"timestamp,omitempty"`
}

type web2NaabuOutput struct {
	Parser    string            `json:"parser"`
	Results   []web2NaabuResult `json:"results"`
	Total     int               `json:"total"`
	Truncated bool              `json:"truncated"`
	Malformed bool              `json:"malformed,omitempty"`
	Snippet   string            `json:"snippet,omitempty"`
}

func parseNaabuJSONL(input []byte, maxBytes int) string {
	const parser = "naabu-jsonl"
	trimmed := bytes.TrimSpace(input)
	if len(trimmed) == 0 {
		return ""
	}
	if len(input) > web2ParserMaxInputBytes {
		return web2Fallback(parser, input, maxBytes)
	}
	out := web2NaabuOutput{Parser: parser, Results: []web2NaabuResult{}}
	seen := map[string]bool{}
	malformedLines := 0
	for _, line := range bytes.Split(trimmed, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var raw struct {
			IP        string `json:"ip"`
			Host      string `json:"host"`
			Port      int    `json:"port"`
			Protocol  string `json:"protocol"`
			TLS       bool   `json:"tls"`
			Timestamp string `json:"timestamp"`
		}
		if err := json.Unmarshal(line, &raw); err != nil {
			malformedLines++
			continue
		}
		ip := cleanParsedText(raw.IP, 128)
		if ip == "" {
			ip = cleanParsedText(raw.Host, 128)
		}
		if ip == "" || raw.Port < 1 || raw.Port > 65535 {
			malformedLines++
			continue
		}
		protocol := strings.ToLower(cleanParsedText(raw.Protocol, 16))
		if protocol == "" {
			protocol = "tcp"
		}
		key := ip + "|" + strconv.Itoa(raw.Port) + "|" + protocol
		if seen[key] {
			continue
		}
		seen[key] = true
		out.Total++
		if len(out.Results) >= maxNaabuResults {
			out.Truncated = true
			continue
		}
		out.Results = append(out.Results, web2NaabuResult{
			IP:        ip,
			Port:      raw.Port,
			Protocol:  protocol,
			TLS:       raw.TLS,
			Timestamp: cleanParsedText(raw.Timestamp, 64),
		})
	}
	if len(out.Results) == 0 && malformedLines > 0 {
		return web2Fallback(parser, input, maxBytes)
	}
	if malformedLines > 0 {
		out.Malformed = true
	}
	return web2EncodeJSON(parser, out, maxBytes)
}

// ---------------------------------------------------------------------------
// nikto JSON
// ---------------------------------------------------------------------------

type web2NiktoVulnerability struct {
	ID         string `json:"id,omitempty"`
	References string `json:"references,omitempty"`
	Method     string `json:"method,omitempty"`
	URL        string `json:"url,omitempty"`
	Message    string `json:"msg,omitempty"`
}

type web2NiktoHost struct {
	Host            string                   `json:"host"`
	IP              string                   `json:"ip,omitempty"`
	Port            int                      `json:"port,omitempty"`
	ServerBanner    string                   `json:"server_banner,omitempty"`
	StartTime       string                   `json:"start_time,omitempty"`
	EndTime         string                   `json:"end_time,omitempty"`
	SSLInfo         string                   `json:"ssl_info,omitempty"`
	Vulnerabilities []web2NiktoVulnerability `json:"vulnerabilities"`
}

type web2NiktoOutput struct {
	Parser        string          `json:"parser"`
	Hosts         []web2NiktoHost `json:"hosts"`
	TotalFindings int             `json:"total_findings"`
	Truncated     bool            `json:"truncated"`
	Malformed     bool            `json:"malformed,omitempty"`
	Snippet       string          `json:"snippet,omitempty"`
}

func parseNiktoJSON(input []byte, maxBytes int) string {
	const parser = "nikto-json"
	trimmed := bytes.TrimSpace(input)
	if len(trimmed) == 0 {
		return ""
	}
	if len(input) > web2ParserMaxInputBytes {
		return web2Fallback(parser, input, maxBytes)
	}
	var rawHosts []struct {
		Host            string          `json:"host"`
		IP              string          `json:"ip"`
		Port            int             `json:"port"`
		ServerBanner    json.RawMessage `json:"server_banner"`
		StartTime       string          `json:"start_time"`
		EndTime         string          `json:"end_time"`
		SSLInfo         json.RawMessage `json:"ssl_info"`
		Vulnerabilities []struct {
			ID         json.RawMessage `json:"id"`
			References json.RawMessage `json:"references"`
			Method     string          `json:"method"`
			URL        string          `json:"url"`
			Msg        string          `json:"msg"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(trimmed, &rawHosts); err != nil {
		return web2Fallback(parser, input, maxBytes)
	}
	if trimmed[0] != '[' {
		return web2Fallback(parser, input, maxBytes)
	}
	out := web2NiktoOutput{Parser: parser, Hosts: []web2NiktoHost{}}
	for _, rh := range rawHosts {
		if len(out.Hosts) >= maxNiktoHosts {
			out.Truncated = true
			break
		}
		host := web2NiktoHost{
			Host:            cleanParsedText(rh.Host, 512),
			IP:              cleanParsedText(rh.IP, 128),
			Port:            rh.Port,
			ServerBanner:    cleanWeb2RawText(rh.ServerBanner, 500),
			StartTime:       cleanParsedText(rh.StartTime, 64),
			EndTime:         cleanParsedText(rh.EndTime, 64),
			SSLInfo:         cleanWeb2RawText(rh.SSLInfo, 500),
			Vulnerabilities: []web2NiktoVulnerability{},
		}
		for _, rv := range rh.Vulnerabilities {
			out.TotalFindings++
			if len(host.Vulnerabilities) >= maxNiktoVulnerabilities || out.TotalFindings > maxNiktoVulnerabilities {
				out.Truncated = true
				continue
			}
			host.Vulnerabilities = append(host.Vulnerabilities, web2NiktoVulnerability{
				ID:         cleanWeb2RawText(rv.ID, 128),
				References: cleanWeb2RawText(rv.References, 512),
				Method:     cleanParsedText(rv.Method, 32),
				URL:        cleanParsedText(rv.URL, 1024),
				Message:    cleanParsedText(rv.Msg, 1000),
			})
		}
		out.Hosts = append(out.Hosts, host)
	}
	return web2EncodeJSON(parser, out, maxBytes)
}

func findWeb2OutputFile(files []CollectedFile, wantPath string) (CollectedFile, error) {
	for _, f := range files {
		if f.Path == wantPath {
			return f, nil
		}
	}
	return CollectedFile{}, fmt.Errorf("toolexec: missing collected output file %q", wantPath)
}

func parseNiktoFiles(files []CollectedFile) (any, error) {
	file, err := findWeb2OutputFile(files, "/work/out/nikto.json")
	if err != nil {
		return nil, err
	}
	out := parseNiktoJSON(file.Data, 0)
	if out == "" {
		out = web2Fallback("nikto-json", file.Data, 0)
	}
	if !json.Valid([]byte(out)) {
		return nil, errors.New("toolexec: nikto parser produced invalid JSON")
	}
	return json.RawMessage(out), nil
}

// ---------------------------------------------------------------------------
// gitleaks JSON
// ---------------------------------------------------------------------------

type web2GitleaksFinding struct {
	RuleID      string   `json:"rule_id"`
	Description string   `json:"description,omitempty"`
	File        string   `json:"file,omitempty"`
	StartLine   int      `json:"start_line,omitempty"`
	EndLine     int      `json:"end_line,omitempty"`
	StartColumn int      `json:"start_column,omitempty"`
	EndColumn   int      `json:"end_column,omitempty"`
	Match       string   `json:"match,omitempty"`
	Secret      string   `json:"secret,omitempty"`
	Entropy     float64  `json:"entropy,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	Tags        []string `json:"tags,omitempty"`
}

type web2GitleaksOutput struct {
	Parser    string                `json:"parser"`
	Findings  []web2GitleaksFinding `json:"findings"`
	Total     int                   `json:"total"`
	Truncated bool                  `json:"truncated"`
	Malformed bool                  `json:"malformed,omitempty"`
	Snippet   string                `json:"snippet,omitempty"`
}

func redactGitleaksMatch(match string) string {
	upper := strings.ToUpper(match)
	if strings.Contains(upper, "REDACTED") {
		if strings.EqualFold(strings.TrimSpace(match), "REDACTED") {
			return "[REDACTED]"
		}
		return match
	}
	if idx := strings.IndexByte(match, '='); idx >= 0 && idx < len(match)-1 {
		return match[:idx+1] + "[REDACTED]"
	}
	if strings.Contains(match, ":") {
		if idx := strings.IndexByte(match, ':'); idx >= 0 && idx < len(match)-1 {
			return match[:idx+1] + " [REDACTED]"
		}
	}
	return "[REDACTED]"
}

func parseGitleaksJSON(input []byte, maxBytes int) string {
	const parser = "gitleaks-json"
	trimmed := bytes.TrimSpace(input)
	if len(trimmed) == 0 {
		return ""
	}
	if len(input) > web2ParserMaxInputBytes {
		return web2Fallback(parser, input, maxBytes)
	}
	if trimmed[0] != '[' {
		return web2Fallback(parser, input, maxBytes)
	}
	var raw []struct {
		RuleID      string   `json:"RuleID"`
		Description string   `json:"Description"`
		StartLine   int      `json:"StartLine"`
		EndLine     int      `json:"EndLine"`
		StartColumn int      `json:"StartColumn"`
		EndColumn   int      `json:"EndColumn"`
		Match       string   `json:"Match"`
		Secret      string   `json:"Secret"`
		File        string   `json:"File"`
		Entropy     float64  `json:"Entropy"`
		Fingerprint string   `json:"Fingerprint"`
		Tags        []string `json:"Tags"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return web2Fallback(parser, input, maxBytes)
	}
	out := web2GitleaksOutput{Parser: parser, Findings: []web2GitleaksFinding{}}
	for _, rf := range raw {
		out.Total++
		if len(out.Findings) >= maxGitleaksFindings {
			out.Truncated = true
			continue
		}
		match := rf.Match
		secretRaw := strings.TrimSpace(rf.Secret)
		if secretRaw != "" {
			if !strings.Contains(strings.ToUpper(secretRaw), "REDACTED") && !strings.Contains(secretRaw, "[REDACTED]") {
				match = strings.ReplaceAll(match, secretRaw, "[REDACTED]")
			}
			match = redactGitleaksMatch(match)
		}
		cleanMatch := cleanParsedText(match, 512)
		if strings.EqualFold(cleanMatch, "REDACTED") {
			cleanMatch = "[REDACTED]"
		}
		secret := ""
		if secretRaw != "" {
			secret = "[REDACTED]"
		}
		finding := web2GitleaksFinding{
			RuleID:      cleanParsedText(rf.RuleID, 128),
			Description: cleanParsedText(rf.Description, 500),
			File:        cleanParsedText(rf.File, 1024),
			StartLine:   rf.StartLine,
			EndLine:     rf.EndLine,
			StartColumn: rf.StartColumn,
			EndColumn:   rf.EndColumn,
			Match:       cleanMatch,
			Secret:      secret,
			Entropy:     rf.Entropy,
			Fingerprint: cleanParsedText(rf.Fingerprint, 512),
		}
		for _, tag := range rf.Tags {
			if len(finding.Tags) >= 10 {
				break
			}
			clean := cleanParsedText(tag, 64)
			if clean != "" {
				finding.Tags = append(finding.Tags, clean)
			}
		}
		out.Findings = append(out.Findings, finding)
	}
	return web2EncodeJSON(parser, out, maxBytes)
}

func parseGitleaksFiles(files []CollectedFile) (any, error) {
	file, err := findWeb2OutputFile(files, "/work/out/gitleaks.json")
	if err != nil {
		return nil, err
	}
	out := parseGitleaksJSON(file.Data, 0)
	if out == "" {
		out = web2Fallback("gitleaks-json", file.Data, 0)
	}
	if !json.Valid([]byte(out)) {
		return nil, errors.New("toolexec: gitleaks parser produced invalid JSON")
	}
	return json.RawMessage(out), nil
}

// ---------------------------------------------------------------------------
// trufflehog JSONL
// ---------------------------------------------------------------------------

type web2TrufflehogFinding struct {
	DetectorName string `json:"detector_name"`
	DetectorType int    `json:"detector_type,omitempty"`
	DecoderName  string `json:"decoder_name,omitempty"`
	Verified     bool   `json:"verified"`
	SourceName   string `json:"source_name,omitempty"`
	File         string `json:"file,omitempty"`
	Line         int    `json:"line,omitempty"`
	Redacted     string `json:"redacted"`
}

type web2TrufflehogOutput struct {
	Parser    string                  `json:"parser"`
	Findings  []web2TrufflehogFinding `json:"findings"`
	Total     int                     `json:"total"`
	Truncated bool                    `json:"truncated"`
	Malformed bool                    `json:"malformed,omitempty"`
	Snippet   string                  `json:"snippet,omitempty"`
}

func extractTrufflehogSource(metadata map[string]json.RawMessage) (string, int, bool) {
	if len(metadata) == 0 {
		return "", 0, false
	}
	dataRaw, ok := metadata["Data"]
	if !ok {
		return "", 0, false
	}
	var data map[string]map[string]any
	dec := json.NewDecoder(bytes.NewReader(dataRaw))
	dec.UseNumber()
	if err := dec.Decode(&data); err != nil {
		return "", 0, false
	}
	keys := make([]string, 0, len(data))
	for k := range data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		entry := data[k]
		if entry == nil {
			continue
		}
		file, _ := entry["file"].(string)
		if file == "" {
			continue
		}
		line := 0
		switch v := entry["line"].(type) {
		case json.Number:
			if n, err := v.Int64(); err == nil && n >= 0 && n <= 2147483647 {
				line = int(n)
			}
		case float64:
			if v >= 0 && v <= 2147483647 {
				line = int(v)
			}
		case string:
			line = cleanWeb2Int(v)
		}
		return file, line, true
	}
	return "", 0, false
}

func parseTrufflehogJSONL(input []byte, maxBytes int) string {
	const parser = "trufflehog-jsonl"
	trimmed := bytes.TrimSpace(input)
	if len(trimmed) == 0 {
		return ""
	}
	if len(input) > web2ParserMaxInputBytes {
		return web2Fallback(parser, input, maxBytes)
	}
	out := web2TrufflehogOutput{Parser: parser, Findings: []web2TrufflehogFinding{}}
	malformedLines := 0
	for _, line := range bytes.Split(trimmed, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var top map[string]json.RawMessage
		if err := json.Unmarshal(line, &top); err != nil {
			malformedLines++
			continue
		}
		if len(top) == 0 {
			malformedLines++
			continue
		}
		_, hasLevel := top["level"]
		_, hasMsg := top["msg"]
		_, hasDetector := top["DetectorName"]
		if !hasDetector {
			if hasLevel || hasMsg {
				// Normal trufflehog structured log lines are ignored.
				continue
			}
			malformedLines++
			continue
		}
		var raw struct {
			DetectorType   int                        `json:"DetectorType"`
			DetectorName   string                     `json:"DetectorName"`
			DecoderName    string                     `json:"DecoderName"`
			Verified       bool                       `json:"Verified"`
			SourceName     string                     `json:"SourceName"`
			SourceMetadata map[string]json.RawMessage `json:"SourceMetadata"`
		}
		if err := json.Unmarshal(line, &raw); err != nil {
			malformedLines++
			continue
		}
		out.Total++
		if len(out.Findings) >= maxTrufflehogFindings {
			out.Truncated = true
			continue
		}
		file, lineNo, _ := extractTrufflehogSource(raw.SourceMetadata)
		finding := web2TrufflehogFinding{
			DetectorName: cleanParsedText(raw.DetectorName, 128),
			DetectorType: raw.DetectorType,
			DecoderName:  cleanParsedText(raw.DecoderName, 64),
			Verified:     raw.Verified,
			SourceName:   cleanParsedText(raw.SourceName, 128),
			File:         cleanParsedText(file, 1024),
			Line:         lineNo,
			// Trufflehog's Raw/RawV2/SecretParts/Redacted fields can contain
			// the full secret (Redacted is not guaranteed to mask it); never
			// echo them to model output.
			Redacted: "[REDACTED]",
		}
		out.Findings = append(out.Findings, finding)
	}
	if len(out.Findings) == 0 && malformedLines > 0 {
		return web2Fallback(parser, input, maxBytes)
	}
	if malformedLines > 0 {
		out.Malformed = true
	}
	return web2EncodeJSON(parser, out, maxBytes)
}
