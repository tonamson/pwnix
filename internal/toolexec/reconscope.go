package toolexec

import (
	"encoding/json"
	"fmt"
	"strings"

	"pwnix/internal/scope"
	"pwnix/internal/toolcatalog"
)

// isReconScopeTool reports whether toolName is one of the M8 recon tools whose
// scope pre-check is performed explicitly before approval/container creation.
// Task 4 extends this with the intrusive/extension recon tools.
func isReconScopeTool(toolName string) bool {
	switch toolName {
	case "subfinder", "dnsx", "httpx", "katana", "gau",
		"ffuf", "nuclei", "sqlmap", "dns_axfr", "pcap_analyze":
		return true
	}
	return false
}

func reconScopeDenied(tool, target, reason string) error {
	if strings.TrimSpace(reason) == "" {
		reason = "target is not allowed by scope"
	}
	return fmt.Errorf("%w: %s target %q: %s", ErrScopeDenied, tool, target, reason)
}

// reconArgsString extracts a required string field.
func reconArgsString(argsObj map[string]any, field string) (string, error) {
	value, ok := argsObj[field].(string)
	if !ok || strings.TrimSpace(value) == "" {
		return "", fmt.Errorf("toolexec: %s is required", field)
	}
	return value, nil
}

// reconArgsStringList extracts a required string-array field.
func reconArgsStringList(argsObj map[string]any, field string) ([]string, error) {
	raw, ok := argsObj[field]
	if !ok {
		return nil, fmt.Errorf("toolexec: %s is required", field)
	}
	switch typed := raw.(type) {
	case []any:
		out := make([]string, 0, len(typed))
		for i, item := range typed {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("toolexec: %s[%d] must be a string", field, i)
			}
			out = append(out, s)
		}
		return out, nil
	case []string:
		return append([]string(nil), typed...), nil
	default:
		return nil, fmt.Errorf("toolexec: %s must be an array of strings", field)
	}
}

// reconHostTargetURL converts an httpx/katana target that may be a full URL or
// a bare host/IP into a URL suitable for CheckURL.
func reconHostTargetURL(target string) (string, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", fmt.Errorf("empty target")
	}
	if strings.Contains(target, "://") {
		return target, nil
	}
	return "https://" + strings.TrimSuffix(target, "/") + "/", nil
}

// checkReconScope runs the explicit scope pre-check for the M8 passive probe/
// crawl recon tools. Exclude rules always win; invalid targets and empty
// matchers fail closed.
func checkReconScope(manifest toolcatalog.Manifest, matcher *scope.Matcher, argsObj map[string]any) (scopeCheckRecord, error) {
	record := scopeCheckRecord{Allowed: true}
	switch manifest.Name {
	case "subfinder", "gau":
		domain, err := reconArgsString(argsObj, "domain")
		if err != nil {
			return record, fmt.Errorf("%w: %v", ErrScopeDenied, err)
		}
		match := matcher.CheckHostAnyPort(domain)
		if !match.Allowed {
			return record, reconScopeDenied(manifest.Name, domain, match.Reason)
		}
		record.Allowed = true
		record.Reason = match.Reason
		record.MatchedRuleID = match.MatchedRuleID
		record.MatchedRuleKind = match.MatchedRuleKind
	case "dnsx":
		domains, err := reconArgsStringList(argsObj, "domains")
		if err != nil {
			return record, fmt.Errorf("%w: %v", ErrScopeDenied, err)
		}
		firstMatched := ""
		firstKind := ""
		for _, domain := range domains {
			match := matcher.CheckHostAnyPort(domain)
			if !match.Allowed {
				return record, reconScopeDenied(manifest.Name, domain, match.Reason)
			}
			if firstMatched == "" {
				firstMatched = match.MatchedRuleID
				firstKind = match.MatchedRuleKind
			}
		}
		record.Allowed = true
		record.Reason = "all dnsx domains allowed by scope"
		record.MatchedRuleID = firstMatched
		record.MatchedRuleKind = firstKind
	case "httpx", "katana":
		field := "targets"
		if manifest.Name == "katana" {
			field = "urls"
		}
		targets, err := reconArgsStringList(argsObj, field)
		if err != nil {
			return record, fmt.Errorf("%w: %v", ErrScopeDenied, err)
		}
		firstMatched := ""
		firstKind := ""
		for _, target := range targets {
			rawURL, err := reconHostTargetURL(target)
			if err != nil {
				return record, reconScopeDenied(manifest.Name, target, err.Error())
			}
			match := matcher.CheckURL(rawURL)
			if !match.Allowed {
				return record, reconScopeDenied(manifest.Name, target, match.Reason)
			}
			if firstMatched == "" {
				firstMatched = match.MatchedRuleID
				firstKind = match.MatchedRuleKind
			}
		}
		record.Allowed = true
		record.Reason = fmt.Sprintf("all %s %s allowed by scope", manifest.Name, field)
		record.MatchedRuleID = firstMatched
		record.MatchedRuleKind = firstKind
	case "ffuf":
		rawTemplate, err := reconArgsString(argsObj, "url_template")
		if err != nil {
			return record, fmt.Errorf("%w: %v", ErrScopeDenied, err)
		}
		if !strings.Contains(rawTemplate, "FUZZ") {
			return record, reconScopeDenied(manifest.Name, rawTemplate, "url_template must contain FUZZ")
		}
		probe := strings.ReplaceAll(rawTemplate, "FUZZ", "x")
		if _, err := toolcatalog.ValidateURLTarget(probe); err != nil {
			return record, reconScopeDenied(manifest.Name, rawTemplate, "invalid url_template after FUZZ substitution")
		}
		match := matcher.CheckURL(probe)
		if !match.Allowed {
			return record, reconScopeDenied(manifest.Name, rawTemplate, match.Reason)
		}
		record.Allowed = true
		record.Reason = match.Reason
		record.MatchedRuleID = match.MatchedRuleID
		record.MatchedRuleKind = match.MatchedRuleKind
		record.TargetURL = probe
	case "nuclei":
		targets, err := reconArgsStringList(argsObj, "targets")
		if err != nil {
			return record, fmt.Errorf("%w: %v", ErrScopeDenied, err)
		}
		firstMatched := ""
		firstKind := ""
		for _, target := range targets {
			rawURL, err := reconHostTargetURL(target)
			if err != nil {
				return record, reconScopeDenied(manifest.Name, target, err.Error())
			}
			match := matcher.CheckURL(rawURL)
			if !match.Allowed {
				return record, reconScopeDenied(manifest.Name, target, match.Reason)
			}
			if firstMatched == "" {
				firstMatched = match.MatchedRuleID
				firstKind = match.MatchedRuleKind
			}
		}
		record.Allowed = true
		record.Reason = "all nuclei targets allowed by scope"
		record.MatchedRuleID = firstMatched
		record.MatchedRuleKind = firstKind
	case "sqlmap":
		rawURL, err := reconArgsString(argsObj, "url")
		if err != nil {
			return record, fmt.Errorf("%w: %v", ErrScopeDenied, err)
		}
		match := matcher.CheckURL(rawURL)
		if !match.Allowed {
			return record, reconScopeDenied(manifest.Name, rawURL, match.Reason)
		}
		record.Allowed = true
		record.Reason = match.Reason
		record.MatchedRuleID = match.MatchedRuleID
		record.MatchedRuleKind = match.MatchedRuleKind
		record.TargetURL = rawURL
	case "dns_axfr":
		domain, err := reconArgsString(argsObj, "domain")
		if err != nil {
			return record, fmt.Errorf("%w: %v", ErrScopeDenied, err)
		}
		nameserver, err := reconArgsString(argsObj, "nameserver")
		if err != nil {
			return record, fmt.Errorf("%w: %v", ErrScopeDenied, err)
		}
		anyPort := matcher.CheckHostAnyPort(domain)
		if !anyPort.Allowed {
			return record, reconScopeDenied(manifest.Name, domain, anyPort.Reason)
		}
		portMatch := matcher.CheckHost(domain, 53)
		if !portMatch.Allowed {
			return record, reconScopeDenied(manifest.Name, domain, "explicit port 53 required: "+portMatch.Reason)
		}
		nsMatch := matcher.CheckHost(nameserver, 53)
		if !nsMatch.Allowed {
			return record, reconScopeDenied(manifest.Name, nameserver, nsMatch.Reason)
		}
		record.Allowed = true
		record.Reason = "dns_axfr domain and nameserver allowed on port 53"
		record.MatchedRuleID = nsMatch.MatchedRuleID
		record.MatchedRuleKind = nsMatch.MatchedRuleKind
	case "pcap_analyze":
		if _, err := reconArgsString(argsObj, "input_artifact_id"); err != nil {
			return record, fmt.Errorf("%w: %v", ErrScopeDenied, err)
		}
		// Offline read-only artifact analysis performs no network access.
		record.Allowed = true
		record.Reason = "offline artifact analysis: no network scope check"
	default:
		// Non-recon tools: caller handles their own scope check.
		return record, fmt.Errorf("toolexec: checkReconScope does not handle %s", manifest.Name)
	}
	return record, nil
}

// filterScopeURLs post-filters parsed katana/gau output JSON, removing
// out-of-scope URLs and adding a filtered_out count. Non-JSON or unknown
// shapes are returned unchanged.
func filterScopeURLs(tool string, matcher *scope.Matcher, outputJSON string) string {
	if matcher == nil {
		return outputJSON
	}
	trimmed := strings.TrimSpace(outputJSON)
	if trimmed == "" {
		return outputJSON
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
		return outputJSON
	}
	filtered := 0
	switch tool {
	case "katana":
		raw, ok := doc["endpoints"]
		if !ok {
			return outputJSON
		}
		items, ok := raw.([]any)
		if !ok {
			return outputJSON
		}
		kept := make([]any, 0, len(items))
		for _, item := range items {
			u, ok := item.(string)
			if !ok {
				filtered++
				continue
			}
			if matcher.CheckURL(u).Allowed {
				kept = append(kept, u)
			} else {
				filtered++
			}
		}
		doc["endpoints"] = kept
	case "gau":
		raw, ok := doc["urls"]
		if !ok {
			return outputJSON
		}
		items, ok := raw.([]any)
		if !ok {
			return outputJSON
		}
		kept := make([]any, 0, len(items))
		for _, item := range items {
			entry, ok := item.(map[string]any)
			if !ok {
				filtered++
				continue
			}
			u, _ := entry["url"].(string)
			if u != "" && matcher.CheckURL(u).Allowed {
				kept = append(kept, entry)
			} else {
				filtered++
			}
		}
		doc["urls"] = kept
	default:
		return outputJSON
	}
	doc["filtered_out"] = filtered
	encoded, err := marshalJSONNoEscape(doc)
	if err != nil {
		return outputJSON
	}
	return string(encoded)
}
