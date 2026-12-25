package toolcatalog

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
)

// M8 Task 3 passive/probe/crawl recon tool constants and fixed argv builders.
const (
	reconPassiveToolSubfinder = "subfinder"
	reconPassiveToolDNSX      = "dnsx"
	reconPassiveToolHTTPX     = "httpx"
	reconPassiveToolKatana    = "katana"
	reconPassiveToolGAU       = "gau"

	reconSubfinderBinary = "/usr/local/bin/subfinder"
	reconDNSXBinary      = "/usr/local/bin/dnsx"
	reconHTTPXBinary     = "/usr/local/bin/httpx"
	reconKatanaBinary    = "/usr/local/bin/katana"
	reconGAUBinary       = "/usr/local/bin/gau"

	// ReconStagedTargetsPath is the read-only staged target list consumed by
	// dnsx/httpx/katana.
	ReconStagedTargetsPath = "/work/input/targets.txt"

	reconSubfinderSources = "crtsh,hackertarget"
)

var (
	reconDNSXRecordTypeOrder = []string{"A", "AAAA", "CNAME", "MX", "TXT", "NS"}
	reconDNSXRecordTypeFlag  = map[string]string{
		"A":     "-a",
		"AAAA":  "-aaaa",
		"CNAME": "-cname",
		"MX":    "-mx",
		"TXT":   "-txt",
		"NS":    "-ns",
	}
	reconGAUProviderOrder = []string{"wayback", "commoncrawl", "otx"}
)

func init() {
	mustRegisterReconPassiveArgBuilder(reconPassiveToolSubfinder, buildSubfinderArgs)
	mustRegisterReconPassiveArgBuilder(reconPassiveToolDNSX, buildDNSXArgs)
	mustRegisterReconPassiveArgBuilder(reconPassiveToolHTTPX, buildHTTPXArgs)
	mustRegisterReconPassiveArgBuilder(reconPassiveToolKatana, buildKatanaArgs)
	mustRegisterReconPassiveArgBuilder(reconPassiveToolGAU, buildGAUArgs)
}

func mustRegisterReconPassiveArgBuilder(name string, fn ArgBuilder) {
	if err := RegisterArgBuilder(name, fn); err != nil {
		panic(fmt.Sprintf("toolcatalog: register recon passive arg builder %s: %v", name, err))
	}
}

func reconRequireToolIdentity(m Manifest, wantName, wantBinary string) error {
	if m.Name != wantName {
		return fmt.Errorf("recon builder %s cannot build manifest %q", wantName, m.Name)
	}
	if m.Binary != wantBinary {
		return fmt.Errorf("recon manifest %s binary must be %s; got %q", wantName, wantBinary, m.Binary)
	}
	if len(m.ArgvPrefix) == 0 || m.ArgvPrefix[0] != wantBinary {
		return fmt.Errorf("recon manifest %s argv_prefix must start with %s", wantName, wantBinary)
	}
	return nil
}

func reconRejectUnknownFields(obj map[string]any, allowed ...string) error {
	set := make(map[string]bool, len(allowed))
	for _, field := range allowed {
		set[field] = true
	}
	for field := range obj {
		if !set[field] {
			return fmt.Errorf("unknown argument field %q", field)
		}
	}
	return nil
}

func reconStringField(obj map[string]any, field string) (string, error) {
	raw, ok := obj[field]
	if !ok {
		return "", fmt.Errorf("%s is required", field)
	}
	value, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("%s must be a string", field)
	}
	if value == "" || value != strings.TrimSpace(value) {
		return "", fmt.Errorf("%s must be a non-empty string without surrounding whitespace", field)
	}
	for _, r := range value {
		if r == 0 || unicode.IsControl(r) {
			return "", fmt.Errorf("%s must not contain control characters", field)
		}
	}
	if strings.HasPrefix(value, "-") {
		return "", fmt.Errorf("%s must not start with a dash", field)
	}
	return value, nil
}

func reconIntFieldInRange(obj map[string]any, field string, min, max, def int) (int, error) {
	raw, ok := obj[field]
	if !ok {
		return def, nil
	}
	n, err := JSONIntValue(raw)
	if err != nil {
		return 0, fmt.Errorf("%s %w", field, err)
	}
	if n < min || n > max {
		return 0, fmt.Errorf("%s must be between %d and %d; got %d", field, min, max, n)
	}
	return n, nil
}

func reconBoolField(obj map[string]any, field string, def bool) (bool, error) {
	raw, ok := obj[field]
	if !ok {
		return def, nil
	}
	value, ok := raw.(bool)
	if !ok {
		return false, fmt.Errorf("%s must be a boolean", field)
	}
	return value, nil
}

func reconStringArrayField(obj map[string]any, field string, minItems, maxItems int) ([]string, error) {
	raw, ok := obj[field]
	if !ok {
		return nil, fmt.Errorf("%s is required", field)
	}
	var items []string
	switch typed := raw.(type) {
	case []any:
		items = make([]string, 0, len(typed))
		for i, item := range typed {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("%s[%d] must be a string", field, i)
			}
			items = append(items, s)
		}
	case []string:
		items = append(items, typed...)
	default:
		return nil, fmt.Errorf("%s must be an array of strings", field)
	}
	if len(items) < minItems || len(items) > maxItems {
		return nil, fmt.Errorf("%s must contain between %d and %d entries; got %d", field, minItems, maxItems, len(items))
	}
	seen := make(map[string]bool, len(items))
	for i, item := range items {
		if seen[item] {
			return nil, fmt.Errorf("%s contains duplicate entry %q", field, item)
		}
		seen[item] = true
		items[i] = item
	}
	return items, nil
}

// validateReconDomain validates a strict DNS hostname for passive recon
// domain arguments (at least two labels, lowercase, no localhost/IP/control).
func validateReconDomain(raw string) (string, error) {
	domain, err := ValidateHostname(raw)
	if err != nil {
		return "", err
	}
	return domain, nil
}

// validateReconHostOrURL validates an httpx/katana target that may be a full
// http(s) URL or a bare hostname/IP literal.
func validateReconHostOrURL(raw string) (string, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return "", fmt.Errorf("target must be a non-empty value without surrounding whitespace")
	}
	if len(raw) > 2048 {
		return "", fmt.Errorf("target exceeds 2048 characters")
	}
	for _, r := range raw {
		if r == 0 || unicode.IsControl(r) {
			return "", fmt.Errorf("target must not contain control characters")
		}
	}
	if strings.ContainsAny(raw, " \t") {
		return "", fmt.Errorf("target must not contain whitespace")
	}
	if strings.HasPrefix(raw, "-") {
		return "", fmt.Errorf("target must not start with a dash")
	}
	if strings.Contains(raw, "://") {
		return ValidateURLTarget(raw)
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		if _, err := ValidateIP(raw); err != nil {
			return "", err
		}
		return addr.Unmap().String(), nil
	}
	return ValidateHostname(raw)
}

func buildSubfinderArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if err := reconRequireToolIdentity(m, reconPassiveToolSubfinder, reconSubfinderBinary); err != nil {
		return nil, err
	}
	if err := reconRejectUnknownFields(obj, "domain", "timeout_s"); err != nil {
		return nil, err
	}
	rawDomain, err := reconStringField(obj, "domain")
	if err != nil {
		return nil, err
	}
	domain, err := validateReconDomain(rawDomain)
	if err != nil {
		return nil, fmt.Errorf("domain: %w", err)
	}
	timeout, err := reconIntFieldInRange(obj, "timeout_s", 1, 120, 30)
	if err != nil {
		return nil, err
	}
	argv := make([]string, 0, len(m.ArgvPrefix)+10)
	argv = append(argv, m.ArgvPrefix...)
	argv = append(argv,
		"-d", domain,
		"-sources", reconSubfinderSources,
		"-silent", "-json", "-disable-update-check", "-no-color",
		"-timeout", strconv.Itoa(timeout),
	)
	return argv, nil
}

func buildDNSXArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if err := reconRequireToolIdentity(m, reconPassiveToolDNSX, reconDNSXBinary); err != nil {
		return nil, err
	}
	if err := reconRejectUnknownFields(obj, "domains", "record_types", "timeout_s"); err != nil {
		return nil, err
	}
	rawDomains, err := reconStringArrayField(obj, "domains", 1, 50)
	if err != nil {
		return nil, err
	}
	for i, raw := range rawDomains {
		if _, err := validateReconDomain(raw); err != nil {
			return nil, fmt.Errorf("domains[%d]: %w", i, err)
		}
	}
	recordTypes := []string{"A", "AAAA", "CNAME"}
	if raw, ok := obj["record_types"]; ok {
		if arr, ok := raw.([]any); ok && len(arr) == 0 {
			// empty list falls back to defaults
		} else if arr, ok := raw.([]string); ok && len(arr) == 0 {
			// empty list falls back to defaults
		} else {
			types, err := reconStringArrayField(obj, "record_types", 1, 6)
			if err != nil {
				return nil, err
			}
			recordTypes = types
		}
	}
	selected := map[string]bool{}
	for _, t := range recordTypes {
		if _, ok := reconDNSXRecordTypeFlag[t]; !ok {
			return nil, fmt.Errorf("record_types contains unsupported type %q", t)
		}
		selected[t] = true
	}
	timeout, err := reconIntFieldInRange(obj, "timeout_s", 1, 60, 10)
	if err != nil {
		return nil, err
	}
	argv := make([]string, 0, len(m.ArgvPrefix)+18)
	argv = append(argv, m.ArgvPrefix...)
	argv = append(argv,
		"-silent", "-json", "-disable-update-check", "-no-color",
		"-retry", "1", "-timeout", strconv.Itoa(timeout),
		"-l", ReconStagedTargetsPath,
	)
	for _, t := range reconDNSXRecordTypeOrder {
		if selected[t] {
			argv = append(argv, reconDNSXRecordTypeFlag[t])
		}
	}
	return argv, nil
}

func buildHTTPXArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if err := reconRequireToolIdentity(m, reconPassiveToolHTTPX, reconHTTPXBinary); err != nil {
		return nil, err
	}
	if err := reconRejectUnknownFields(obj, "targets", "status", "title", "tech_detect", "tls", "follow_redirects", "timeout_s"); err != nil {
		return nil, err
	}
	rawTargets, err := reconStringArrayField(obj, "targets", 1, 50)
	if err != nil {
		return nil, err
	}
	for i, raw := range rawTargets {
		if _, err := validateReconHostOrURL(raw); err != nil {
			return nil, fmt.Errorf("targets[%d]: %w", i, err)
		}
	}
	timeout, err := reconIntFieldInRange(obj, "timeout_s", 1, 120, 10)
	if err != nil {
		return nil, err
	}
	status, err := reconBoolField(obj, "status", true)
	if err != nil {
		return nil, err
	}
	title, err := reconBoolField(obj, "title", true)
	if err != nil {
		return nil, err
	}
	techDetect, err := reconBoolField(obj, "tech_detect", true)
	if err != nil {
		return nil, err
	}
	tls, err := reconBoolField(obj, "tls", false)
	if err != nil {
		return nil, err
	}
	follow, err := reconBoolField(obj, "follow_redirects", false)
	if err != nil {
		return nil, err
	}
	argv := make([]string, 0, len(m.ArgvPrefix)+16)
	argv = append(argv, m.ArgvPrefix...)
	argv = append(argv,
		"-silent", "-json", "-disable-update-check", "-no-color",
		"-threads", "1", "-rl", "1", "-timeout", strconv.Itoa(timeout),
		"-l", ReconStagedTargetsPath,
	)
	if status {
		argv = append(argv, "-status-code")
	}
	if title {
		argv = append(argv, "-title")
	}
	if techDetect {
		argv = append(argv, "-tech-detect")
	}
	if tls {
		argv = append(argv, "-tls-grab")
	}
	if follow {
		argv = append(argv, "-follow-redirects")
	}
	return argv, nil
}

func buildKatanaArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if err := reconRequireToolIdentity(m, reconPassiveToolKatana, reconKatanaBinary); err != nil {
		return nil, err
	}
	if err := reconRejectUnknownFields(obj, "urls", "depth", "max_urls", "timeout_s"); err != nil {
		return nil, err
	}
	rawURLs, err := reconStringArrayField(obj, "urls", 1, 10)
	if err != nil {
		return nil, err
	}
	for i, raw := range rawURLs {
		if _, err := validateReconHostOrURL(raw); err != nil {
			return nil, fmt.Errorf("urls[%d]: %w", i, err)
		}
	}
	depth, err := reconIntFieldInRange(obj, "depth", 1, 3, 2)
	if err != nil {
		return nil, err
	}
	maxURLs, err := reconIntFieldInRange(obj, "max_urls", 1, 200, 100)
	if err != nil {
		return nil, err
	}
	timeout, err := reconIntFieldInRange(obj, "timeout_s", 1, 180, 10)
	if err != nil {
		return nil, err
	}
	argv := make([]string, 0, len(m.ArgvPrefix)+20)
	argv = append(argv, m.ArgvPrefix...)
	// Pinned katana 1.9.0: -u/-list accepts a target list file, and
	// -mdp/-max-domain-pages bounds per-domain pages (no -max-urls flag).
	argv = append(argv,
		"-silent", "-jsonl", "-disable-update-check", "-no-color",
		"-c", "1", "-rl", "1", "-timeout", strconv.Itoa(timeout),
		"-d", strconv.Itoa(depth), "-mdp", strconv.Itoa(maxURLs),
		"-u", ReconStagedTargetsPath,
	)
	return argv, nil
}

func buildGAUArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if err := reconRequireToolIdentity(m, reconPassiveToolGAU, reconGAUBinary); err != nil {
		return nil, err
	}
	if err := reconRejectUnknownFields(obj, "domain", "providers", "limit", "timeout_s"); err != nil {
		return nil, err
	}
	rawDomain, err := reconStringField(obj, "domain")
	if err != nil {
		return nil, err
	}
	domain, err := validateReconDomain(rawDomain)
	if err != nil {
		return nil, fmt.Errorf("domain: %w", err)
	}
	providers := append([]string(nil), reconGAUProviderOrder...)
	if raw, ok := obj["providers"]; ok {
		if arr, ok := raw.([]any); ok && len(arr) == 0 {
			return nil, fmt.Errorf("providers must not be empty")
		} else if arr, ok := raw.([]string); ok && len(arr) == 0 {
			return nil, fmt.Errorf("providers must not be empty")
		} else {
			selected, err := reconStringArrayField(obj, "providers", 1, 3)
			if err != nil {
				return nil, err
			}
			allowed := map[string]bool{}
			for _, p := range reconGAUProviderOrder {
				allowed[p] = true
			}
			for _, p := range selected {
				if !allowed[p] {
					return nil, fmt.Errorf("providers contains unsupported provider %q", p)
				}
			}
			// Deterministic provider order regardless of caller order.
			set := map[string]bool{}
			for _, p := range selected {
				set[p] = true
			}
			providers = providers[:0]
			for _, p := range reconGAUProviderOrder {
				if set[p] {
					providers = append(providers, p)
				}
			}
		}
	}
	if _, err := reconIntFieldInRange(obj, "limit", 1, 5000, 500); err != nil {
		return nil, err
	}
	timeout, err := reconIntFieldInRange(obj, "timeout_s", 1, 120, 30)
	if err != nil {
		return nil, err
	}
	argv := make([]string, 0, len(m.ArgvPrefix)+10)
	argv = append(argv, m.ArgvPrefix...)
	argv = append(argv,
		"--json", "--threads", "1", "--timeout", strconv.Itoa(timeout),
		"--providers", strings.Join(providers, ","),
		domain,
	)
	return argv, nil
}
