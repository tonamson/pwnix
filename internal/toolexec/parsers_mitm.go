package toolexec

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"pwnix/internal/mitm"
)

const (
	mitmParserMaxInputBytes = 4 << 20
	mitmMaxParserHosts      = 64
	mitmMaxParserMethods    = 16
	mitmMaxParserLimits     = 64
	mitmMaxParserEvidence   = 64
)

// MITMNormalizedOutput is the bounded, metadata-only report view of a MITM
// capture or addon HAR. Raw bodies, headers, URLs (with query/userinfo) and
// target tokens are never copied into this normalized structure.
type MITMNormalizedOutput struct {
	Parser       string   `json:"parser"`
	EngagementID string   `json:"engagement_id,omitempty"`
	CARef        string   `json:"ca_ref,omitempty"`
	HTTPCount    int      `json:"http_count"`
	WSCount      int      `json:"ws_count"`
	GRPCCount    int      `json:"grpc_count"`
	Hosts        []string `json:"hosts,omitempty"`
	Methods      []string `json:"methods,omitempty"`
	Limitations  []string `json:"limitations,omitempty"`
	EvidenceIDs  []string `json:"evidence_ids,omitempty"`
	Truncated    bool     `json:"truncated,omitempty"`
	Malformed    bool     `json:"malformed,omitempty"`
	Snippet      string   `json:"snippet,omitempty"`
}

func init() {
	if err := RegisterParser("mitm-json", parseMITMStdout); err != nil {
		panic(fmt.Sprintf("toolexec: register mitm parser: %v", err))
	}
}

func parseMITMStdout(input []byte, maxBytes int) (string, bool) {
	if len(bytes.TrimSpace(input)) == 0 {
		return "", false
	}
	if maxBytes <= 0 {
		maxBytes = parsedOutputDefaultMaxBytes
	}
	const parser = "mitm-json"
	if len(input) > mitmParserMaxInputBytes {
		return desktopFallbackOutput(parser, input, maxBytes), true
	}
	trimmed := bytes.TrimSpace(input)
	var top map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &top); err != nil || top == nil {
		return desktopFallbackOutput(parser, input, maxBytes), true
	}
	var captured mitm.Capture
	if _, isHAR := top["log"]; isHAR {
		parsed, err := mitm.ParseHAR(trimmed, int64(mitmParserMaxInputBytes))
		if err != nil {
			// Keep the parser result structured without echoing untrusted HAR.
			return desktopFallbackOutput(parser, input, maxBytes), true
		}
		captured = parsed
	} else {
		recognized := false
		for _, key := range []string{"http", "ws", "grpc", "limitations", "engagement_id", "evidence_ids", "ca_ref"} {
			if _, ok := top[key]; ok {
				recognized = true
				break
			}
		}
		if !recognized || json.Unmarshal(trimmed, &captured) != nil {
			return desktopFallbackOutput(parser, input, maxBytes), true
		}
	}

	out := MITMNormalizedOutput{
		Parser:       parser,
		EngagementID: cleanParsedText(captured.EngagementID, 128),
		CARef:        cleanParsedText(captured.CARef, 128),
		HTTPCount:    len(captured.HTTP),
		WSCount:      len(captured.WS),
		GRPCCount:    len(captured.GRPC),
	}
	seenHosts := map[string]bool{}
	addHost := func(rawURL string) {
		if len(out.Hosts) >= mitmMaxParserHosts {
			out.Truncated = true
			return
		}
		parsed, err := url.Parse(rawURL)
		if err != nil {
			return
		}
		host := strings.ToLower(strings.TrimSpace(parsed.Hostname()))
		if host == "" || seenHosts[host] {
			return
		}
		host = cleanParsedText(host, 256)
		if host == "" {
			return
		}
		seenHosts[host] = true
		out.Hosts = append(out.Hosts, host)
	}
	seenMethods := map[string]bool{}
	addMethod := func(raw string) {
		if len(out.Methods) >= mitmMaxParserMethods {
			out.Truncated = true
			return
		}
		method := strings.ToUpper(strings.TrimSpace(raw))
		if method == "" || len(method) > 16 || seenMethods[method] {
			return
		}
		seenMethods[method] = true
		out.Methods = append(out.Methods, method)
	}
	for _, rec := range captured.HTTP {
		addHost(rec.URL)
		addMethod(rec.Method)
	}
	for _, frame := range captured.WS {
		addHost(frame.URL)
	}
	for _, call := range captured.GRPC {
		addHost(call.URL)
	}
	sort.Strings(out.Hosts)
	sort.Strings(out.Methods)
	for _, limitation := range captured.Limitations {
		if len(out.Limitations) >= mitmMaxParserLimits {
			out.Truncated = true
			break
		}
		safe := cleanParsedText(limitation, 256)
		if safe != "" {
			out.Limitations = append(out.Limitations, safe)
		}
	}
	for _, id := range captured.EvidenceIDs {
		if len(out.EvidenceIDs) >= mitmMaxParserEvidence {
			out.Truncated = true
			break
		}
		safe := cleanParsedText(id, 128)
		if safe != "" {
			out.EvidenceIDs = append(out.EvidenceIDs, safe)
		}
	}
	return encodeDesktopOutput(parser, out, maxBytes), true
}
