package toolcatalog

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// M8 Task 4 intrusive/extension recon tool constants and fixed argv builders.
const (
	reconActiveToolFFUF        = "ffuf"
	reconActiveToolNuclei      = "nuclei"
	reconActiveToolSQLMap      = "sqlmap"
	reconActiveToolDNSAXFR     = "dns_axfr"
	reconActiveToolPCAPAnalyze = "pcap_analyze"

	reconFFUFBinary    = "/usr/local/bin/ffuf"
	reconNucleiBinary  = "/usr/local/bin/nuclei"
	reconSQLMapBinary  = "/usr/local/bin/sqlmap"
	reconDNSAXFRBinary = "/usr/bin/dig"
	reconPCAPBinary    = "/usr/bin/tshark"

	// ReconFFUFOutputPath is the fixed ffuf JSON output path collected from
	// the container and parsed by the tool-name file parser.
	ReconFFUFOutputPath = "/work/out/ffuf.json"
	// ReconNucleiTemplatesRoot is the curated allowlist template root baked
	// into pwnix-tools-web:local.
	ReconNucleiTemplatesRoot = "/opt/rt-nuclei-templates"
	// ReconPCAPInputPath is the fixed read-only staged PCAP destination.
	ReconPCAPInputPath = "/work/input/capture.pcap"
)

var (
	reconNucleiGroupOrder = []string{"cves", "exposures", "misconfig", "takeover"}
	reconNucleiGroupSet   = map[string]bool{"takeover": true, "exposures": true, "misconfig": true, "cves": true}
	reconNucleiSevOrder   = []string{"info", "low", "medium", "high", "critical"}
	reconNucleiSevSet     = map[string]bool{"info": true, "low": true, "medium": true, "high": true, "critical": true}
)

func init() {
	registerReconArgBuilderOrPanic(reconActiveToolFFUF, buildFFUFArgs)
	registerReconArgBuilderOrPanic(reconActiveToolNuclei, buildNucleiArgs)
	registerReconArgBuilderOrPanic(reconActiveToolSQLMap, buildSQLMapArgs)
	registerReconArgBuilderOrPanic(reconActiveToolDNSAXFR, buildDNSAXFRArgs)
	registerReconArgBuilderOrPanic(reconActiveToolPCAPAnalyze, buildPCAPAnalyzeArgs)
}

func registerReconArgBuilderOrPanic(name string, fn ArgBuilder) {
	if err := RegisterArgBuilder(name, fn); err != nil {
		panic(fmt.Sprintf("toolcatalog: register recon arg builder %s: %v", name, err))
	}
}

// validateReconFUFUrlTemplate requires exactly the fixed FUZZ keyword and a
// valid in-scope-style http(s) URL once FUZZ is substituted.
func validateReconFUFUrlTemplate(raw string) (string, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return "", fmt.Errorf("url_template must be a non-empty value without surrounding whitespace")
	}
	if len(raw) > 2048 {
		return "", fmt.Errorf("url_template exceeds 2048 characters")
	}
	if strings.HasPrefix(raw, "-") {
		return "", fmt.Errorf("url_template must not start with a dash")
	}
	for _, r := range raw {
		if r == 0 || r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("url_template must not contain control characters")
		}
	}
	if strings.ContainsAny(raw, " \t") {
		return "", fmt.Errorf("url_template must not contain whitespace")
	}
	if !strings.Contains(raw, "FUZZ") {
		return "", fmt.Errorf("url_template must contain the FUZZ keyword")
	}
	probe := strings.ReplaceAll(raw, "FUZZ", "x")
	if _, err := ValidateURLTarget(probe); err != nil {
		return "", fmt.Errorf("url_template after FUZZ substitution: %w", err)
	}
	return raw, nil
}

func buildFFUFArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if err := reconRequireToolIdentity(m, reconActiveToolFFUF, reconFFUFBinary); err != nil {
		return nil, err
	}
	if err := reconRejectUnknownFields(obj, "url_template", "wordlist_id", "method", "match_codes", "timeout_s"); err != nil {
		return nil, err
	}
	rawTemplate, err := reconStringField(obj, "url_template")
	if err != nil {
		return nil, err
	}
	urlTemplate, err := validateReconFUFUrlTemplate(rawTemplate)
	if err != nil {
		return nil, err
	}
	wordlistID, err := reconStringField(obj, "wordlist_id")
	if err != nil {
		return nil, err
	}
	if wordlistID != "dir-small" && wordlistID != "dir-medium" {
		return nil, fmt.Errorf("wordlist_id must be dir-small or dir-medium; got %q", wordlistID)
	}
	method := "GET"
	if raw, ok := obj["method"]; ok {
		s, ok := raw.(string)
		if !ok || (s != "GET" && s != "POST") {
			return nil, fmt.Errorf("method must be GET or POST")
		}
		method = s
	}
	matchCodes := []int{200, 204, 301, 302, 307, 401, 403}
	if raw, ok := obj["match_codes"]; ok {
		codes, err := reconIntArrayField(raw, "match_codes", 100, 599, 8)
		if err != nil {
			return nil, err
		}
		if len(codes) > 0 {
			matchCodes = codes
		}
	}
	timeout, err := reconIntFieldInRange(obj, "timeout_s", 1, 180, 10)
	if err != nil {
		return nil, err
	}
	codeStrings := make([]string, 0, len(matchCodes))
	for _, code := range matchCodes {
		codeStrings = append(codeStrings, strconv.Itoa(code))
	}
	argv := make([]string, 0, len(m.ArgvPrefix)+22)
	argv = append(argv, m.ArgvPrefix...)
	argv = append(argv,
		"-s", "-noninteractive", "-of", "json", "-o", ReconFFUFOutputPath,
		"-w", "/work/data/"+wordlistID,
		"-u", urlTemplate,
		"-X", method,
		"-mc", strings.Join(codeStrings, ","),
		"-rate", "1", "-t", "1", "-p", "1",
		"-timeout", strconv.Itoa(timeout),
	)
	return argv, nil
}

func reconIntArrayField(raw any, field string, min, max, maxItems int) ([]int, error) {
	var items []any
	switch typed := raw.(type) {
	case []any:
		items = typed
	case []int:
		items = make([]any, len(typed))
		for i, v := range typed {
			items[i] = v
		}
	default:
		return nil, fmt.Errorf("%s must be an array of integers", field)
	}
	if len(items) > maxItems {
		return nil, fmt.Errorf("%s exceeds %d entries", field, maxItems)
	}
	seen := map[int]bool{}
	out := make([]int, 0, len(items))
	for i, item := range items {
		n, err := JSONIntValue(item)
		if err != nil {
			return nil, fmt.Errorf("%s[%d] %w", field, i, err)
		}
		if n < min || n > max {
			return nil, fmt.Errorf("%s[%d] must be between %d and %d; got %d", field, i, min, max, n)
		}
		if seen[n] {
			return nil, fmt.Errorf("%s contains duplicate entry %d", field, n)
		}
		seen[n] = true
		out = append(out, n)
	}
	sort.Ints(out)
	return out, nil
}

func buildNucleiArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if err := reconRequireToolIdentity(m, reconActiveToolNuclei, reconNucleiBinary); err != nil {
		return nil, err
	}
	if err := reconRejectUnknownFields(obj, "targets", "template_group_ids", "severities", "timeout_s"); err != nil {
		return nil, err
	}
	rawTargets, err := reconStringArrayField(obj, "targets", 1, 25)
	if err != nil {
		return nil, err
	}
	for i, raw := range rawTargets {
		if _, err := validateReconHostOrURL(raw); err != nil {
			return nil, fmt.Errorf("targets[%d]: %w", i, err)
		}
	}
	rawGroups, err := reconStringArrayField(obj, "template_group_ids", 1, 4)
	if err != nil {
		return nil, err
	}
	groupSet := map[string]bool{}
	for _, g := range rawGroups {
		if !reconNucleiGroupSet[g] {
			return nil, fmt.Errorf("template_group_ids contains unsupported group %q", g)
		}
		groupSet[g] = true
	}
	// Deterministic sorted group / template paths (no duplicates possible via set).
	groups := make([]string, 0, len(groupSet))
	for _, g := range reconNucleiGroupOrder {
		if groupSet[g] {
			groups = append(groups, g)
		}
	}
	var severities []string
	if _, ok := obj["severities"]; ok {
		list, err := reconStringArrayField(obj, "severities", 1, 5)
		if err != nil {
			return nil, err
		}
		sevSet := map[string]bool{}
		for _, s := range list {
			if !reconNucleiSevSet[s] {
				return nil, fmt.Errorf("severities contains unsupported severity %q", s)
			}
			sevSet[s] = true
		}
		for _, s := range reconNucleiSevOrder {
			if sevSet[s] {
				severities = append(severities, s)
			}
		}
	}
	timeout, err := reconIntFieldInRange(obj, "timeout_s", 1, 300, 10)
	if err != nil {
		return nil, err
	}
	argv := make([]string, 0, len(m.ArgvPrefix)+24)
	argv = append(argv, m.ArgvPrefix...)
	argv = append(argv,
		"-duc", "-silent", "-jsonl", "-nc", "-ni", "-no-interactsh",
		"-c", "1", "-rl", "1", "-timeout", strconv.Itoa(timeout),
		"-l", ReconStagedTargetsPath,
	)
	for _, g := range groups {
		argv = append(argv, "-t", ReconNucleiTemplatesRoot+"/"+g)
	}
	if len(severities) > 0 {
		argv = append(argv, "-severity", strings.Join(severities, ","))
	}
	return argv, nil
}

func buildSQLMapArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if err := reconRequireToolIdentity(m, reconActiveToolSQLMap, reconSQLMapBinary); err != nil {
		return nil, err
	}
	if err := reconRejectUnknownFields(obj, "url", "method", "data", "level", "risk", "technique", "timeout_s"); err != nil {
		return nil, err
	}
	rawURL, err := reconStringField(obj, "url")
	if err != nil {
		return nil, err
	}
	url, err := ValidateURLTarget(rawURL)
	if err != nil {
		return nil, fmt.Errorf("url: %w", err)
	}
	method := "GET"
	if raw, ok := obj["method"]; ok {
		s, ok := raw.(string)
		if !ok || (s != "GET" && s != "POST") {
			return nil, fmt.Errorf("method must be GET or POST")
		}
		method = s
	}
	data, hasData := obj["data"]
	if method == "POST" {
		s, ok := data.(string)
		if !hasData || !ok || strings.TrimSpace(s) == "" {
			return nil, fmt.Errorf("data is required for method POST")
		}
		if len(s) > 4096 || strings.ContainsAny(s, "\x00\r\n") {
			return nil, fmt.Errorf("data must be <=4096 characters without control characters")
		}
	} else if hasData {
		return nil, fmt.Errorf("data is only allowed when method is POST")
	}
	level := 1
	if raw, ok := obj["level"]; ok {
		n, err := JSONIntValue(raw)
		if err != nil || (n != 1 && n != 2) {
			return nil, fmt.Errorf("level must be 1 or 2")
		}
		level = n
	}
	if raw, ok := obj["risk"]; ok {
		n, err := JSONIntValue(raw)
		if err != nil || n != 1 {
			return nil, fmt.Errorf("risk must be 1")
		}
	}
	if raw, ok := obj["technique"]; ok {
		s, ok := raw.(string)
		if !ok || s != "BEUST" {
			return nil, fmt.Errorf("technique must be BEUST")
		}
	}
	timeout, err := reconIntFieldInRange(obj, "timeout_s", 10, 120, 30)
	if err != nil {
		return nil, err
	}
	argv := make([]string, 0, len(m.ArgvPrefix)+18)
	argv = append(argv, m.ArgvPrefix...)
	argv = append(argv,
		"-u", url,
		"--batch",
		"--disable-coloring",
		"--output-dir=/work/out",
		"--timeout="+strconv.Itoa(timeout),
		"--retries=1",
		"--threads=1",
		"--delay=1",
		"--level="+strconv.Itoa(level),
		"--risk=1",
		"--technique=BEUST",
		"--proxy={{PWNIX_PROXY_URL}}",
	)
	if method == "POST" {
		argv = append(argv, "--method=POST", "--data="+data.(string))
	}
	return argv, nil
}

func buildDNSAXFRArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if err := reconRequireToolIdentity(m, reconActiveToolDNSAXFR, reconDNSAXFRBinary); err != nil {
		return nil, err
	}
	if err := reconRejectUnknownFields(obj, "domain", "nameserver", "ports"); err != nil {
		return nil, err
	}
	rawDomain, err := reconStringField(obj, "domain")
	if err != nil {
		return nil, err
	}
	domain, err := ValidateHostname(rawDomain)
	if err != nil {
		return nil, fmt.Errorf("domain: %w", err)
	}
	rawNS, err := reconStringField(obj, "nameserver")
	if err != nil {
		return nil, err
	}
	addr, err := netip.ParseAddr(rawNS)
	if err != nil || !addr.IsValid() || addr.Zone() != "" {
		return nil, fmt.Errorf("nameserver must be an IP literal")
	}
	nameserver := addr.Unmap().String()
	if raw, ok := obj["ports"]; ok {
		s, ok := raw.(string)
		if !ok || s != "53" {
			return nil, fmt.Errorf("ports must be 53")
		}
	}
	argv := make([]string, 0, len(m.ArgvPrefix)+12)
	argv = append(argv, m.ArgvPrefix...)
	argv = append(argv,
		"+nocmd", "+noall", "+answer", "+tcp", "+tries=1", "+time=5",
		"-p", "53", "-t", "AXFR", domain, "@"+nameserver,
	)
	return argv, nil
}

func buildPCAPAnalyzeArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if err := reconRequireToolIdentity(m, reconActiveToolPCAPAnalyze, reconPCAPBinary); err != nil {
		return nil, err
	}
	if err := reconRejectUnknownFields(obj, "input_artifact_id", "max_packets"); err != nil {
		return nil, err
	}
	artifactID, err := reconStringField(obj, "input_artifact_id")
	if err != nil {
		return nil, err
	}
	if _, err := ValidateArtifactID(artifactID); err != nil {
		return nil, fmt.Errorf("input_artifact_id: %w", err)
	}
	maxPackets, err := reconIntFieldInRange(obj, "max_packets", 1, 1000, 200)
	if err != nil {
		return nil, err
	}
	argv := make([]string, 0, len(m.ArgvPrefix)+8)
	argv = append(argv, m.ArgvPrefix...)
	argv = append(argv,
		"-n", "-r", ReconPCAPInputPath, "-c", strconv.Itoa(maxPackets), "-T", "json",
	)
	return argv, nil
}
