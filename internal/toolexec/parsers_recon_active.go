package toolexec

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"pwnix/internal/toolcatalog"
)

// M8 Task 4 intrusive/extension recon parsers, ffuf file parser/collector and
// dig-axfr argument enrichment.
const (
	reconParserFFUF    = "ffuf-json"
	reconParserNuclei  = "nuclei-jsonl"
	reconParserSQLMap  = "sqlmap-text"
	reconParserDigAXFR = "dig-axfr"
	reconParserTshark  = "tshark-json"

	reconMaxFFUFHits       = 2000
	reconMaxNucleiFindings = 1000
	reconMaxSQLMapFindings = 100
	reconMaxAXFRRecords    = 5000
	reconMaxTsharkPackets  = 1000
)

func init() {
	for name, fn := range map[string]ParserFunc{
		reconParserFFUF:    parseFFUFStdout,
		reconParserNuclei:  parseNucleiJSONL,
		reconParserSQLMap:  parseSQLMapText,
		reconParserDigAXFR: parseDigAXFRText,
		reconParserTshark:  parseTsharkJSON,
	} {
		if err := RegisterParser(name, fn); err != nil {
			panic(fmt.Sprintf("toolexec: register recon active parser %s: %v", name, err))
		}
	}
	if err := RegisterFileParser("ffuf", parseFFUFCollectedFiles); err != nil {
		panic(fmt.Sprintf("toolexec: register ffuf file parser: %v", err))
	}
	if err := RegisterCollectFiles("ffuf", ffufCollectFiles); err != nil {
		panic(fmt.Sprintf("toolexec: register ffuf collect files: %v", err))
	}
}

func ffufCollectFiles(_ toolcatalog.Manifest, _ map[string]any) ([]string, error) {
	return []string{toolcatalog.ReconFFUFOutputPath}, nil
}

type ffufHit struct {
	URL    string `json:"url"`
	Status int    `json:"status"`
	Length int    `json:"length"`
	Words  int    `json:"words"`
}

type ffufParserOutput struct {
	Parser    string    `json:"parser"`
	Hits      []ffufHit `json:"hits"`
	Total     int       `json:"total"`
	Truncated bool      `json:"truncated"`
}

type ffufRawOutput struct {
	Results []struct {
		URL    string `json:"url"`
		Status int    `json:"status"`
		Length int    `json:"length"`
		Words  int    `json:"words"`
	} `json:"results"`
}

func parseFFUFRaw(raw []byte) (ffufParserOutput, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || len(trimmed) > 4<<20 {
		return ffufParserOutput{}, false
	}
	var doc ffufRawOutput
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		return ffufParserOutput{}, false
	}
	out := ffufParserOutput{Parser: reconParserFFUF, Hits: []ffufHit{}}
	out.Total = len(doc.Results)
	seen := map[string]bool{}
	for _, r := range doc.Results {
		u := normalizeReconURL(r.URL, 2048)
		if u == "" {
			continue
		}
		key := fmt.Sprintf("%s|%d|%d|%d", u, r.Status, r.Length, r.Words)
		if seen[key] {
			continue
		}
		seen[key] = true
		out.Hits = append(out.Hits, ffufHit{URL: u, Status: r.Status, Length: r.Length, Words: r.Words})
		if len(out.Hits) >= reconMaxFFUFHits {
			out.Truncated = true
			break
		}
	}
	if len(out.Hits) == 0 && out.Total == 0 {
		// Valid empty ffuf result (no matches) is still a parseable document.
		return out, true
	}
	if len(out.Hits) == 0 {
		return ffufParserOutput{}, false
	}
	return out, true
}

func parseFFUFStdout(input []byte, _ int) (string, bool) {
	out, ok := parseFFUFRaw(input)
	if !ok {
		return "", false
	}
	return marshalReconParserOutput(out)
}

func parseFFUFCollectedFiles(files []CollectedFile) (any, error) {
	var target *CollectedFile
	for i := range files {
		if files[i].Path == toolcatalog.ReconFFUFOutputPath {
			target = &files[i]
			break
		}
	}
	if target == nil {
		return nil, fmt.Errorf("toolexec: ffuf output file %s was not collected", toolcatalog.ReconFFUFOutputPath)
	}
	out, ok := parseFFUFRaw(target.Data)
	if !ok {
		return nil, fmt.Errorf("toolexec: ffuf output file is malformed or empty")
	}
	return out, nil
}

type nucleiFinding struct {
	TemplateID string   `json:"template_id"`
	Type       string   `json:"type"`
	Severity   string   `json:"severity"`
	Host       string   `json:"host"`
	URL        string   `json:"url"`
	MatchedAt  string   `json:"matched_at"`
	Name       string   `json:"name"`
	Tags       []string `json:"tags"`
}

type nucleiParserOutput struct {
	Parser    string          `json:"parser"`
	Findings  []nucleiFinding `json:"findings"`
	Truncated bool            `json:"truncated"`
}

func parseNucleiJSONL(input []byte, _ int) (string, bool) {
	out := nucleiParserOutput{Parser: reconParserNuclei, Findings: []nucleiFinding{}}
	seen := map[string]bool{}
	valid, stopped := iterateReconJSONL(input, func(obj map[string]any) bool {
		templateID := cleanParsedText(reconAnyString(obj["template-id"]), 128)
		if templateID == "" {
			return true
		}
		info, _ := obj["info"].(map[string]any)
		name := cleanParsedText(reconAnyString(info["name"]), 256)
		severity := cleanParsedText(reconAnyString(info["severity"]), 32)
		if severity == "" {
			severity = cleanParsedText(reconAnyString(obj["severity"]), 32)
		}
		tags := cleanStringList(reconAnyStrings(info["tags"]), 20, 64)
		if tags == nil {
			tags = []string{}
		}
		host := cleanParsedText(reconAnyString(obj["host"]), 253)
		u := normalizeReconURL(reconAnyString(obj["url"]), 2048)
		matchedAt := normalizeReconURL(reconAnyString(obj["matched-at"]), 2048)
		if u == "" {
			u = matchedAt
		}
		key := templateID + "|" + host + "|" + matchedAt + "|" + u
		if seen[key] {
			return true
		}
		seen[key] = true
		out.Findings = append(out.Findings, nucleiFinding{
			TemplateID: templateID,
			Type:       cleanParsedText(reconAnyString(obj["type"]), 32),
			Severity:   severity,
			Host:       host,
			URL:        u,
			MatchedAt:  matchedAt,
			Name:       name,
			Tags:       tags,
		})
		if len(out.Findings) >= reconMaxNucleiFindings {
			out.Truncated = true
			return false
		}
		return true
	})
	if valid == 0 || len(out.Findings) == 0 {
		return "", false
	}
	if stopped {
		out.Truncated = true
	}
	return marshalReconParserOutput(out)
}

type sqlmapFinding struct {
	Parameter string `json:"parameter"`
	Type      string `json:"type"`
	Title     string `json:"title"`
}

type sqlmapParserOutput struct {
	Parser     string          `json:"parser"`
	Vulnerable bool            `json:"vulnerable"`
	Findings   []sqlmapFinding `json:"findings"`
	Truncated  bool            `json:"truncated"`
}

var (
	sqlmapInjectableRE       = regexp.MustCompile(`(?i)\b(GET|POST|COOKIE|HEADER|URI|HOST|REFERER|USER-AGENT)\s+parameter\s+'([^']+)'\s+is\s+'([^']*)'\s+injectable`)
	sqlmapVulnerableMethodRE = regexp.MustCompile(`(?i)\b(GET|POST|COOKIE|HEADER|URI|HOST|REFERER|USER-AGENT)\s+parameter\s+'([^']+)'\s+is\s+vulnerable`)
	sqlmapVulnerableRE       = regexp.MustCompile(`(?i)\bparameter\s+'([^']+)'\s+is\s+vulnerable`)
	sqlmapParamBlockRE       = regexp.MustCompile(`(?i)^Parameter:\s*([^\s(]+)\s*\(([^)]+)\)`)
	sqlmapTypeRE             = regexp.MustCompile(`(?i)^Type:\s*(.+)$`)
	sqlmapTitleRE            = regexp.MustCompile(`(?i)^Title:\s*(.+)$`)
)

func parseSQLMapText(input []byte, _ int) (string, bool) {
	out := sqlmapParserOutput{Parser: reconParserSQLMap, Findings: []sqlmapFinding{}}
	seen := map[string]bool{}
	sawHint := false
	truncated := false
	add := func(parameter, typ, title string) {
		parameter = cleanParsedText(parameter, 128)
		typ = cleanParsedText(typ, 64)
		title = cleanParsedText(title, 240)
		if parameter == "" {
			return
		}
		key := parameter + "|" + typ + "|" + title
		if seen[key] {
			return
		}
		seen[key] = true
		out.Findings = append(out.Findings, sqlmapFinding{Parameter: parameter, Type: typ, Title: title})
		if len(out.Findings) >= reconMaxSQLMapFindings {
			truncated = true
		}
	}
	lines := strings.Split(string(input), "\n")
	var blockParam, blockType string
	for _, rawLine := range lines {
		line := cleanParsedText(rawLine, 1024)
		if line == "" {
			blockParam, blockType = "", ""
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "[info]") || strings.Contains(lower, "sqlmap") ||
			strings.Contains(lower, "parameter:") || strings.Contains(lower, "back-end dbms") {
			sawHint = true
		}
		if m := sqlmapInjectableRE.FindStringSubmatch(line); m != nil {
			add(m[2], m[1], m[3])
			continue
		}
		if m := sqlmapVulnerableMethodRE.FindStringSubmatch(line); m != nil {
			add(m[2], m[1], "parameter is vulnerable")
			continue
		}
		if m := sqlmapVulnerableRE.FindStringSubmatch(line); m != nil {
			add(m[1], "parameter", "parameter is vulnerable")
			continue
		}
		if m := sqlmapParamBlockRE.FindStringSubmatch(line); m != nil {
			blockParam, blockType = m[1], m[2]
			continue
		}
		if blockParam != "" {
			if m := sqlmapTypeRE.FindStringSubmatch(line); m != nil {
				blockType = m[1]
				continue
			}
			if m := sqlmapTitleRE.FindStringSubmatch(line); m != nil {
				add(blockParam, blockType, m[1])
				continue
			}
		}
	}
	if truncated {
		out.Truncated = true
	}
	if len(out.Findings) > 0 {
		out.Vulnerable = true
		return marshalReconParserOutput(out)
	}
	if !sawHint {
		return "", false
	}
	return marshalReconParserOutput(out)
}

type digAXFRRecord struct {
	Name  string `json:"name"`
	TTL   int    `json:"ttl"`
	Class string `json:"class"`
	Type  string `json:"type"`
	Data  string `json:"data"`
}

type digAXFRParserOutput struct {
	Parser       string          `json:"parser"`
	Domain       string          `json:"domain"`
	Nameserver   string          `json:"nameserver"`
	ZoneTransfer bool            `json:"zone_transfer"`
	Records      []digAXFRRecord `json:"records"`
	Truncated    bool            `json:"truncated"`
}

func parseDigAXFRText(input []byte, _ int) (string, bool) {
	out := digAXFRParserOutput{Parser: reconParserDigAXFR, Records: []digAXFRRecord{}}
	seen := map[string]bool{}
	sawComment := false
	truncated := false
	for _, rawLine := range strings.Split(string(input), "\n") {
		line := cleanParsedText(rawLine, 2048)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, ";") {
			sawComment = true
			if strings.HasPrefix(strings.ToUpper(line), ";; SERVER:") {
				fields := strings.Fields(line)
				if len(fields) >= 3 {
					out.Nameserver = strings.TrimSuffix(cleanParsedText(fields[2], 64), "#53")
				}
			}
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		ttl, err := strconv.Atoi(fields[1])
		if err != nil || ttl < 0 {
			continue
		}
		class := strings.ToUpper(fields[2])
		if class != "IN" && class != "CH" && class != "HS" {
			continue
		}
		typ := strings.ToUpper(fields[3])
		data := cleanParsedText(strings.Join(fields[4:], " "), 1024)
		if data == "" {
			continue
		}
		name := strings.TrimSuffix(cleanParsedText(fields[0], 253), ".")
		if name == "" {
			continue
		}
		key := fmt.Sprintf("%s|%d|%s|%s|%s", name, ttl, class, typ, data)
		if seen[key] {
			continue
		}
		seen[key] = true
		out.Records = append(out.Records, digAXFRRecord{Name: name, TTL: ttl, Class: class, Type: typ, Data: data})
		if out.Domain == "" && typ == "SOA" {
			out.Domain = name
		}
		if len(out.Records) >= reconMaxAXFRRecords {
			truncated = true
			break
		}
	}
	if truncated {
		out.Truncated = true
	}
	if len(out.Records) > 0 {
		out.ZoneTransfer = true
		if out.Domain == "" {
			out.Domain = out.Records[0].Name
		}
		return marshalReconParserOutput(out)
	}
	if !sawComment {
		return "", false
	}
	return marshalReconParserOutput(out)
}

// enrichDigAXFROutput fills the validated domain/nameserver arguments into the
// parsed dig-axfr JSON document (the parser itself only sees stdout).
func enrichDigAXFROutput(out string, argsObj map[string]any) string {
	var doc digAXFRParserOutput
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		return out
	}
	if domain, ok := argsObj["domain"].(string); ok && strings.TrimSpace(domain) != "" {
		doc.Domain = strings.ToLower(strings.TrimSpace(domain))
	}
	if nameserver, ok := argsObj["nameserver"].(string); ok && strings.TrimSpace(nameserver) != "" {
		doc.Nameserver = strings.TrimSpace(nameserver)
	}
	encoded, ok := marshalReconParserOutput(doc)
	if !ok {
		return out
	}
	return encoded
}

type tsharkPacket struct {
	SrcIP       string   `json:"src_ip"`
	DstIP       string   `json:"dst_ip"`
	SrcPort     int      `json:"src_port"`
	DstPort     int      `json:"dst_port"`
	Protocols   []string `json:"protocols"`
	DNSQuery    string   `json:"dns_query"`
	DNSResponse string   `json:"dns_response"`
	HTTPHost    string   `json:"http_host"`
	HTTPMethod  string   `json:"http_method"`
	HTTPURI     string   `json:"http_uri"`
	TLSSNI      string   `json:"tls_sni"`
}

type tsharkParserOutput struct {
	Parser      string         `json:"parser"`
	PacketCount int            `json:"packet_count"`
	Packets     []tsharkPacket `json:"packets"`
	Truncated   bool           `json:"truncated"`
}

func tsharkFirstString(v any) string {
	switch typed := v.(type) {
	case string:
		return typed
	case []any:
		for _, item := range typed {
			if s, ok := item.(string); ok && s != "" {
				return s
			}
		}
	case []string:
		for _, s := range typed {
			if s != "" {
				return s
			}
		}
	}
	return ""
}

func tsharkPort(v any) int {
	s := strings.TrimSpace(tsharkFirstString(v))
	if s == "" {
		return 0
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 65535 {
		return 0
	}
	return n
}

func tsharkLayerMap(raw map[string]any, key string) map[string]any {
	m, _ := raw[key].(map[string]any)
	return m
}

func tsharkPacketFromMap(raw map[string]any) (tsharkPacket, bool) {
	source, ok := raw["_source"].(map[string]any)
	if !ok {
		return tsharkPacket{}, false
	}
	layers, ok := source["layers"].(map[string]any)
	if !ok {
		return tsharkPacket{}, false
	}
	var pkt tsharkPacket
	frame := tsharkLayerMap(layers, "frame")
	if protocols := tsharkFirstString(frame["frame.protocols"]); protocols != "" {
		clean := cleanStringList(strings.Split(protocols, ":"), 16, 32)
		pkt.Protocols = clean
	}
	if pkt.Protocols == nil {
		pkt.Protocols = []string{}
	}
	if ip := tsharkLayerMap(layers, "ip"); ip != nil {
		pkt.SrcIP = cleanParsedText(tsharkFirstString(ip["ip.src"]), 64)
		pkt.DstIP = cleanParsedText(tsharkFirstString(ip["ip.dst"]), 64)
	} else if ip6 := tsharkLayerMap(layers, "ipv6"); ip6 != nil {
		pkt.SrcIP = cleanParsedText(tsharkFirstString(ip6["ipv6.src"]), 64)
		pkt.DstIP = cleanParsedText(tsharkFirstString(ip6["ipv6.dst"]), 64)
	}
	if tcp := tsharkLayerMap(layers, "tcp"); tcp != nil {
		pkt.SrcPort = tsharkPort(tcp["tcp.srcport"])
		pkt.DstPort = tsharkPort(tcp["tcp.dstport"])
	} else if udp := tsharkLayerMap(layers, "udp"); udp != nil {
		pkt.SrcPort = tsharkPort(udp["udp.srcport"])
		pkt.DstPort = tsharkPort(udp["udp.dstport"])
	}
	if dns := tsharkLayerMap(layers, "dns"); dns != nil {
		pkt.DNSQuery = cleanParsedText(reconAnyString(tsharkFirstString(dns["dns.qry.name"])), 253)
		pkt.DNSResponse = cleanParsedText(tsharkFirstString(dns["dns.resp.name"]), 253)
	}
	if http := tsharkLayerMap(layers, "http"); http != nil {
		pkt.HTTPHost = cleanParsedText(tsharkFirstString(http["http.host"]), 253)
		pkt.HTTPMethod = cleanParsedText(tsharkFirstString(http["http.request.method"]), 16)
		pkt.HTTPURI = cleanParsedText(tsharkFirstString(http["http.request.uri"]), 1024)
	}
	if tls := tsharkLayerMap(layers, "tls"); tls != nil {
		pkt.TLSSNI = cleanParsedText(tsharkFirstString(tls["tls.handshake.extensions_server_name"]), 253)
	}
	return pkt, true
}

func parseTsharkJSON(input []byte, _ int) (string, bool) {
	trimmed := bytes.TrimSpace(input)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return "", false
	}
	var rawPackets []map[string]any
	if err := json.Unmarshal(trimmed, &rawPackets); err != nil {
		return "", false
	}
	out := tsharkParserOutput{Parser: reconParserTshark, PacketCount: len(rawPackets), Packets: []tsharkPacket{}}
	parsedAny := false
	for _, raw := range rawPackets {
		pkt, ok := tsharkPacketFromMap(raw)
		if !ok {
			continue
		}
		parsedAny = true
		out.Packets = append(out.Packets, pkt)
		if len(out.Packets) >= reconMaxTsharkPackets {
			out.Truncated = true
			break
		}
	}
	if !parsedAny {
		return "", false
	}
	if len(rawPackets) > reconMaxTsharkPackets {
		out.Truncated = true
	}
	return marshalReconParserOutput(out)
}
