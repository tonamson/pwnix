package toolexec

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"rtresearch/internal/toolcatalog"
)

const (
	cloudParserMaxInputBytes = 4 << 20
	maxCloudFindings         = 100
	maxCloudResources        = 100
	maxCloudSnippetRunes     = 512
	cloudSnippetSampleBytes  = 4096
)

// CloudFinding is one normalized cloud tool finding.
type CloudFinding struct {
	ID          string `json:"id,omitempty"`
	Title       string `json:"title,omitempty"`
	Severity    string `json:"severity,omitempty"`
	Status      string `json:"status,omitempty"`
	Resource    string `json:"resource,omitempty"`
	Region      string `json:"region,omitempty"`
	Service     string `json:"service,omitempty"`
	Description string `json:"description,omitempty"`
}

// CloudResource is one normalized cloud resource discovered by a cloud tool.
type CloudResource struct {
	ID       string `json:"id,omitempty"`
	Type     string `json:"type,omitempty"`
	Name     string `json:"name,omitempty"`
	Region   string `json:"region,omitempty"`
	URL      string `json:"url,omitempty"`
	Status   string `json:"status,omitempty"`
	Provider string `json:"provider,omitempty"`
}

// CloudNormalizedOutput is the strict normalized output for every cloud CLI
// parser. Malformed/unknown output falls back to a bounded sanitized snippet
// in Snippet with Malformed/Truncated set.
type CloudNormalizedOutput struct {
	Tool          string          `json:"tool"`
	Provider      string          `json:"provider"`
	AccountRef    string          `json:"account_ref"`
	Findings      []CloudFinding  `json:"findings"`
	Resources     []CloudResource `json:"resources"`
	Steps         int             `json:"steps"`
	CleanupStatus string          `json:"cleanup_status"`
	Truncated     bool            `json:"truncated"`
	Malformed     bool            `json:"malformed,omitempty"`
	Snippet       string          `json:"snippet,omitempty"`
}

func init() {
	for parserName, tool := range map[string]string{
		"prowler-json":    "prowler-json",
		"scoutsuite-json": "scoutsuite-json",
		"pacu-json":       "pacu-json",
		"stratus-json":    "stratus-json",
		"cloud-enum-json": "cloud-enum-json",
	} {
		name, toolName := parserName, tool
		if err := RegisterParser(name, func(input []byte, maxBytes int) (string, bool) {
			return parseCloudStdout(toolName, input, maxBytes)
		}); err != nil {
			panic(fmt.Sprintf("toolexec: register cloud parser %s: %v", name, err))
		}
	}
	for toolName, parserName := range map[string]string{
		"prowler_scan":    "prowler-json",
		"scoutsuite_scan": "scoutsuite-json",
		"pacu_action":     "pacu-json",
		"stratus_run":     "stratus-json",
		"cloud_enum_scan": "cloud-enum-json",
	} {
		tool, parser := toolName, parserName
		if err := RegisterFileParser(tool, func(files []CollectedFile) (any, error) {
			return parseCloudOutputFiles(parser, files)
		}); err != nil {
			panic(fmt.Sprintf("toolexec: register cloud file parser %s: %v", tool, err))
		}
	}
	// Prowler and ScoutSuite are directed at /work/out by their wrappers.
	// Pacu session data lives under the /tmp HOME, Stratus is stdout-only, and
	// cloud_enum writes its own non-JSON results tree, so they collect nothing.
	for _, tool := range []string{"prowler_scan", "scoutsuite_scan"} {
		toolName := tool
		if err := RegisterCollectFiles(toolName, func(toolcatalog.Manifest, map[string]any) ([]string, error) {
			return []string{"/work/out"}, nil
		}); err != nil {
			panic(fmt.Sprintf("toolexec: register cloud collect files %s: %v", toolName, err))
		}
	}
}

func parseCloudStdout(tool string, input []byte, maxBytes int) (string, bool) {
	if len(bytes.TrimSpace(input)) == 0 {
		return "", false
	}
	if maxBytes <= 0 {
		maxBytes = parsedOutputDefaultMaxBytes
	}
	if len(input) > cloudParserMaxInputBytes {
		return cloudFallbackOutput(tool, input, maxBytes), true
	}
	out, err := normalizeCloudOutput(tool, input)
	if err != nil {
		return cloudFallbackOutput(tool, input, maxBytes), true
	}
	encoded, ok := encodeCloudOutput(out, maxBytes)
	if !ok {
		return cloudFallbackOutput(tool, input, maxBytes), true
	}
	return encoded, true
}

func newCloudOutput(tool string) CloudNormalizedOutput {
	return CloudNormalizedOutput{
		Tool:      tool,
		Findings:  []CloudFinding{},
		Resources: []CloudResource{},
	}
}

func encodeCloudOutput(out CloudNormalizedOutput, maxBytes int) (string, bool) {
	if out.Findings == nil {
		out.Findings = []CloudFinding{}
	}
	if out.Resources == nil {
		out.Resources = []CloudResource{}
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		return "", false
	}
	if maxBytes <= 0 || len(encoded) <= maxBytes {
		return string(encoded), true
	}
	out.Truncated = true
	for len(encoded) > maxBytes && (len(out.Findings) > 0 || len(out.Resources) > 0) {
		if len(out.Findings) >= len(out.Resources) && len(out.Findings) > 0 {
			out.Findings = out.Findings[:len(out.Findings)-1]
		} else if len(out.Resources) > 0 {
			out.Resources = out.Resources[:len(out.Resources)-1]
		}
		encoded, err = json.Marshal(out)
		if err != nil {
			return "", false
		}
	}
	if len(encoded) <= maxBytes {
		return string(encoded), true
	}
	// Metadata alone may exceed a very small cap; callers still get a valid
	// bounded JSON document (ParseToolOutput applies boundedPartialJSON).
	return string(encoded), true
}

func cloudSanitizedSnippet(input []byte, maxBytes int) string {
	sample := input
	if len(sample) > cloudSnippetSampleBytes {
		sample = sample[:cloudSnippetSampleBytes]
	}
	maxRunes := maxCloudSnippetRunes
	if maxBytes > 0 {
		// Keep the complete fallback JSON comfortably within maxBytes.
		limit := maxBytes / 4
		if limit < 16 {
			limit = 16
		}
		if limit < maxRunes {
			maxRunes = limit
		}
	}
	return cleanParsedText(string(sample), maxRunes)
}

func cloudFallbackOutput(tool string, input []byte, maxBytes int) string {
	out := newCloudOutput(tool)
	out.Truncated = true
	out.Malformed = true
	out.Snippet = cloudSanitizedSnippet(input, maxBytes)
	encoded, err := json.Marshal(out)
	if err == nil && (maxBytes <= 0 || len(encoded) <= maxBytes) {
		return string(encoded)
	}
	// Shrink the snippet until the fallback fits the requested bound.
	snippet := out.Snippet
	for len(snippet) > 0 {
		runes := []rune(snippet)
		if len(runes) <= 1 {
			break
		}
		runes = runes[:len(runes)/2]
		out.Snippet = string(runes)
		encoded, err = json.Marshal(out)
		if err == nil && (maxBytes <= 0 || len(encoded) <= maxBytes) {
			return string(encoded)
		}
	}
	out.Snippet = ""
	encoded, err = json.Marshal(out)
	if err == nil && (maxBytes <= 0 || len(encoded) <= maxBytes) {
		return string(encoded)
	}
	if maxBytes >= len(`{"truncated":true,"malformed":true}`) {
		return `{"truncated":true,"malformed":true}`
	}
	return `{}`
}

func strictDecodeCloudJSON(raw []byte) (any, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, false
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return value, true
}

func decodeCloudRecords(raw []byte, allowJSONL bool) ([]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty cloud output")
	}
	if value, ok := strictDecodeCloudJSON(trimmed); ok {
		if value == nil {
			return nil, fmt.Errorf("null cloud output")
		}
		return []any{value}, nil
	}
	if !allowJSONL {
		return nil, fmt.Errorf("malformed JSON output")
	}
	lines := bytes.Split(trimmed, []byte("\n"))
	if len(lines) < 2 {
		return nil, fmt.Errorf("malformed JSON output")
	}
	records := make([]any, 0, len(lines))
	for i, line := range lines {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			return nil, fmt.Errorf("malformed JSONL line %d", i+1)
		}
		value, ok := strictDecodeCloudJSON(line)
		if !ok {
			return nil, fmt.Errorf("malformed JSONL line %d", i+1)
		}
		obj, ok := value.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("JSONL line %d must be an object", i+1)
		}
		records = append(records, obj)
	}
	if len(records) == 0 {
		return nil, fmt.Errorf("no cloud records")
	}
	return records, nil
}

func normalizeCloudOutput(tool string, raw []byte) (CloudNormalizedOutput, error) {
	switch tool {
	case "prowler-json":
		return normalizeProwlerOutput(raw)
	case "scoutsuite-json":
		return normalizeScoutsuiteOutput(raw)
	case "pacu-json":
		return normalizePacuOutput(raw)
	case "stratus-json":
		return normalizeStratusOutput(raw)
	case "cloud-enum-json":
		return normalizeCloudEnumOutput(raw)
	default:
		return CloudNormalizedOutput{}, fmt.Errorf("unknown cloud parser %q", tool)
	}
}

// ---------------------------------------------------------------------------
// Shared normalization helpers
// ---------------------------------------------------------------------------

func cloudMap(v any) (map[string]any, bool) {
	m, ok := v.(map[string]any)
	return m, ok
}

func cloudMapValue(m map[string]any, keys ...string) (any, bool) {
	for _, key := range keys {
		if v, ok := m[key]; ok && v != nil {
			return v, true
		}
	}
	return nil, false
}

func cloudString(v any) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return s
}

func cloudMapString(m map[string]any, keys ...string) string {
	v, ok := cloudMapValue(m, keys...)
	if !ok {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func cloudNumeric(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i, true
		}
	case float64:
		return int64(n), true
	case int:
		return int64(n), true
	case int64:
		return n, true
	}
	return 0, false
}

func normalizeCloudSeverity(v any) string {
	if s, ok := v.(string); ok {
		lower := strings.ToLower(strings.TrimSpace(s))
		switch lower {
		case "danger":
			return "high"
		case "warning":
			return "medium"
		case "info":
			return "informational"
		}
		return cleanParsedText(lower, 32)
	}
	if n, ok := cloudNumeric(v); ok {
		switch n {
		case 1:
			return "informational"
		case 2:
			return "low"
		case 3:
			return "medium"
		case 4:
			return "high"
		case 5, 6:
			return "critical"
		}
	}
	return ""
}

func cloudSeverityFromMap(m map[string]any, keys ...string) string {
	if v, ok := cloudMapValue(m, keys...); ok {
		return normalizeCloudSeverity(v)
	}
	return ""
}

func cloudAppendFinding(out *CloudNormalizedOutput, f CloudFinding) {
	f.ID = cleanParsedText(f.ID, 256)
	f.Title = cleanParsedText(f.Title, 512)
	f.Severity = cleanParsedText(f.Severity, 32)
	f.Status = cleanParsedText(f.Status, 64)
	f.Resource = cleanParsedText(f.Resource, 1024)
	f.Region = cleanParsedText(f.Region, 64)
	f.Service = cleanParsedText(f.Service, 128)
	f.Description = cleanParsedText(f.Description, 1000)
	if f.ID == "" && f.Title == "" && f.Description == "" && f.Resource == "" && f.Status == "" {
		return
	}
	if len(out.Findings) >= maxCloudFindings {
		out.Truncated = true
		return
	}
	out.Findings = append(out.Findings, f)
}

func cloudAppendResource(out *CloudNormalizedOutput, r CloudResource) {
	r.ID = cleanParsedText(r.ID, 512)
	r.Type = cleanParsedText(r.Type, 128)
	r.Name = cleanParsedText(r.Name, 512)
	r.Region = cleanParsedText(r.Region, 64)
	r.URL = cleanParsedText(r.URL, 1024)
	r.Status = cleanParsedText(r.Status, 64)
	r.Provider = cleanParsedText(r.Provider, 32)
	if r.ID == "" && r.Name == "" && r.URL == "" {
		return
	}
	if len(out.Resources) >= maxCloudResources {
		out.Truncated = true
		return
	}
	out.Resources = append(out.Resources, r)
}

func cloudResourceFromMap(m map[string]any, defaultType, defaultProvider string) CloudResource {
	id := cloudMapString(m, "id", "resource_id", "resourceId", "ResourceId", "arn", "ARN", "ResourceArn")
	name := cloudMapString(m, "name", "resource_name", "resourceName", "bucket", "container", "blob", "key")
	if name == "" {
		name = cloudMapString(m, "user", "role", "user_name", "role_name", "function_name", "instance_id")
	}
	if id == "" {
		id = name
	}
	if name == "" {
		name = id
	}
	typ := cloudMapString(m, "type", "resource_type", "resourceType", "service", "kind")
	if typ == "" {
		typ = defaultType
	}
	provider := cloudMapString(m, "provider", "cloud_provider", "cloud", "Provider")
	if provider == "" {
		provider = defaultProvider
	}
	url := cloudMapString(m, "url", "uri", "URL", "endpoint")
	return CloudResource{
		ID:       id,
		Type:     typ,
		Name:     name,
		Region:   cloudMapString(m, "region", "Region", "region_name"),
		URL:      url,
		Status:   cloudMapString(m, "status", "Status", "state"),
		Provider: provider,
	}
}

func cloudResourcesFromAny(v any, defaultType, defaultProvider string) ([]CloudResource, error) {
	switch items := v.(type) {
	case []any:
		out := make([]CloudResource, 0, len(items))
		for i, item := range items {
			switch x := item.(type) {
			case map[string]any:
				out = append(out, cloudResourceFromMap(x, defaultType, defaultProvider))
			case string:
				out = append(out, CloudResource{ID: x, Name: x, Type: defaultType, Provider: defaultProvider})
			default:
				return nil, fmt.Errorf("resource entry %d has unsupported type", i)
			}
		}
		return out, nil
	case map[string]any:
		keys := make([]string, 0, len(items))
		for k := range items {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := make([]CloudResource, 0, len(keys))
		for _, k := range keys {
			switch x := items[k].(type) {
			case map[string]any:
				r := cloudResourceFromMap(x, defaultType, defaultProvider)
				if r.ID == "" {
					r.ID = k
				}
				if r.Name == "" {
					r.Name = k
				}
				out = append(out, r)
			case string:
				out = append(out, CloudResource{ID: k, Name: k, Type: defaultType, Status: x, Provider: defaultProvider})
			}
		}
		return out, nil
	case string:
		return []CloudResource{{ID: items, Name: items, Type: defaultType, Provider: defaultProvider}}, nil
	default:
		return nil, fmt.Errorf("resources must be an array, object, or string")
	}
}

func cloudFindingFromMap(m map[string]any, defaultService string) CloudFinding {
	resource := cloudMapString(m, "resource", "resource_id", "resource_arn", "ResourceId", "ResourceArn", "resource_name", "Resource", "ResourceArn")
	if resource == "" {
		if rv, ok := cloudMapValue(m, "resource", "Resource"); ok {
			if rm, ok := cloudMap(rv); ok {
				resource = cloudMapString(rm, "id", "name", "arn", "resource_id", "ResourceId")
			}
		}
	}
	service := cloudMapString(m, "service", "service_name", "ServiceName", "service_id")
	if service == "" {
		service = defaultService
	}
	severity := cloudSeverityFromMap(m, "severity", "Severity", "severity_id", "SeverityId", "level", "Level")
	if severity == "" {
		if text, ok := cloudMapValue(m, "severity", "Severity", "level", "Level"); ok {
			severity = normalizeCloudSeverity(text)
		}
	}
	title := cloudMapString(m, "title", "Title", "check_title", "name", "message", "check")
	desc := cloudMapString(m, "description", "Description", "remediation", "Remediation", "summary", "message")
	return CloudFinding{
		ID:          cloudMapString(m, "id", "finding_uid", "FindingUid", "uid", "check_id", "CheckID", "key"),
		Title:       title,
		Severity:    severity,
		Status:      cloudMapString(m, "status", "Status", "status_code", "state"),
		Resource:    resource,
		Region:      cloudMapString(m, "region", "Region", "region_name"),
		Service:     service,
		Description: desc,
	}
}

func cloudFindingsFromArray(v any, defaultService string) ([]CloudFinding, error) {
	arr, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("findings must be an array")
	}
	out := make([]CloudFinding, 0, len(arr))
	for i, item := range arr {
		m, ok := cloudMap(item)
		if !ok {
			return nil, fmt.Errorf("finding entry %d must be an object", i)
		}
		out = append(out, cloudFindingFromMap(m, defaultService))
	}
	return out, nil
}

func cloudMapLooksLikeFinding(m map[string]any) bool {
	for _, key := range []string{
		"id", "finding_uid", "FindingUid", "check_id", "CheckID", "title", "Title",
		"severity", "Severity", "severity_id", "status", "Status", "description",
		"resource", "resource_id", "resource_arn", "ResourceId", "ResourceArn",
	} {
		if _, ok := m[key]; ok {
			return true
		}
	}
	return false
}

func cloudExtractMetadata(out *CloudNormalizedOutput, maps ...map[string]any) {
	for _, m := range maps {
		if m == nil {
			continue
		}
		if out.Provider == "" {
			if provider := cloudMapString(m, "provider", "Provider", "cloud_provider", "cloud"); provider != "" {
				out.Provider = cleanParsedText(strings.ToLower(provider), 32)
			}
		}
		if out.AccountRef == "" {
			if account := cloudMapString(m, "account_ref", "account_id", "AccountId", "accountId", "account"); account != "" {
				out.AccountRef = cleanParsedText(account, 128)
			}
		}
	}
}

func cloudKnownKeys(m map[string]any, keys ...string) bool {
	for _, key := range keys {
		if _, ok := m[key]; ok {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Prowler JSON / OCSF
// ---------------------------------------------------------------------------

func normalizeProwlerOutput(raw []byte) (CloudNormalizedOutput, error) {
	records, err := decodeCloudRecords(raw, true)
	if err != nil {
		return CloudNormalizedOutput{}, err
	}
	out := newCloudOutput("prowler-json")
	var meta []map[string]any
	type findingSource struct {
		m       map[string]any
		service string
	}
	var findingSources []findingSource
	var explicitResources []any

	var collectFindings func(v any) error
	collectFindings = func(v any) error {
		switch x := v.(type) {
		case []any:
			for i, item := range x {
				m, ok := cloudMap(item)
				if !ok {
					return fmt.Errorf("finding entry %d must be an object", i)
				}
				findingSources = append(findingSources, findingSource{m: m})
			}
			return nil
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				m, ok := cloudMap(x[k])
				if !ok {
					return fmt.Errorf("finding %q must be an object", k)
				}
				if _, has := m["id"]; !has {
					if _, hasKey := m["key"]; !hasKey {
						m["key"] = k
					}
				}
				findingSources = append(findingSources, findingSource{m: m})
			}
			return nil
		default:
			return fmt.Errorf("findings has unsupported type")
		}
	}

	recognized := false
	for _, record := range records {
		switch x := record.(type) {
		case []any:
			recognized = true
			for i, item := range x {
				m, ok := cloudMap(item)
				if !ok {
					return CloudNormalizedOutput{}, fmt.Errorf("prowler entry %d must be an object", i)
				}
				findingSources = append(findingSources, findingSource{m: m})
			}
		case map[string]any:
			meta = append(meta, x)
			if fv, ok := x["findings"]; ok {
				recognized = true
				if err := collectFindings(fv); err != nil {
					return CloudNormalizedOutput{}, err
				}
			} else if rv, ok := x["results"]; ok && cloudKnownKeys(x, "results") {
				recognized = true
				if err := collectFindings(rv); err != nil {
					return CloudNormalizedOutput{}, err
				}
			} else if cloudMapLooksLikeFinding(x) {
				recognized = true
				findingSources = append(findingSources, findingSource{m: x})
			} else if cloudKnownKeys(x, "provider", "Provider", "cloud_provider", "account_ref", "account_id", "AccountId", "resources") {
				recognized = true
			}
		default:
			return CloudNormalizedOutput{}, fmt.Errorf("prowler output must contain objects or arrays")
		}
	}
	if !recognized {
		return CloudNormalizedOutput{}, fmt.Errorf("unrecognized prowler output")
	}
	for _, record := range records {
		if m, ok := cloudMap(record); ok {
			if rv, ok := m["resources"]; ok {
				explicitResources = append(explicitResources, rv)
			}
		}
	}
	cloudExtractMetadata(&out, meta...)
	out.Steps = len(records)
	for _, src := range findingSources {
		f := cloudFindingFromMap(src.m, src.service)
		// OCSF finding_info / resources nesting.
		if fi, ok := cloudMap(src.m["finding_info"]); ok {
			if f.ID == "" {
				f.ID = cloudMapString(fi, "uid", "id")
			}
			if f.Title == "" {
				f.Title = cloudMapString(fi, "title", "name")
			}
			if f.Description == "" {
				f.Description = cloudMapString(fi, "desc", "description")
			}
		}
		if f.Resource == "" {
			if rv, ok := cloudMapValue(src.m, "resources", "resource"); ok {
				if rm, ok := cloudMap(rv); ok {
					f.Resource = cloudMapString(rm, "uid", "id", "name", "arn")
				} else if arr, ok := rv.([]any); ok && len(arr) > 0 {
					if rm, ok := cloudMap(arr[0]); ok {
						f.Resource = cloudMapString(rm, "uid", "id", "name", "arn")
					}
				}
			}
		}
		if out.Provider == "" {
			if provider := cloudMapString(src.m, "provider", "Provider", "cloud_provider"); provider != "" {
				out.Provider = cleanParsedText(strings.ToLower(provider), 32)
			}
		}
		if out.AccountRef == "" {
			if account := cloudMapString(src.m, "account_ref", "account_id", "AccountId", "account"); account != "" {
				out.AccountRef = cleanParsedText(account, 128)
			}
		}
		cloudAppendFinding(&out, f)
		if f.Resource != "" {
			cloudAppendResource(&out, CloudResource{
				ID: f.Resource, Name: f.Resource, Type: f.Service, Region: f.Region, Provider: out.Provider,
			})
		}
	}
	for _, rv := range explicitResources {
		resources, err := cloudResourcesFromAny(rv, "resource", out.Provider)
		if err != nil {
			return CloudNormalizedOutput{}, err
		}
		for _, r := range resources {
			cloudAppendResource(&out, r)
		}
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// ScoutSuite JSON
// ---------------------------------------------------------------------------

func normalizeScoutsuiteOutput(raw []byte) (CloudNormalizedOutput, error) {
	records, err := decodeCloudRecords(raw, false)
	if err != nil {
		return CloudNormalizedOutput{}, err
	}
	if len(records) != 1 {
		return CloudNormalizedOutput{}, fmt.Errorf("scoutsuite output must be a single JSON object")
	}
	top, ok := cloudMap(records[0])
	if !ok {
		return CloudNormalizedOutput{}, fmt.Errorf("scoutsuite output must be an object")
	}
	out := newCloudOutput("scoutsuite-json")
	cloudExtractMetadata(&out, top)
	out.Steps = 1
	recognized := false

	if fv, ok := top["findings"]; ok {
		recognized = true
		switch x := fv.(type) {
		case []any:
			findings, err := cloudFindingsFromArray(x, "")
			if err != nil {
				return CloudNormalizedOutput{}, err
			}
			for _, f := range findings {
				cloudAppendFinding(&out, f)
			}
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				m, ok := cloudMap(x[k])
				if !ok {
					return CloudNormalizedOutput{}, fmt.Errorf("finding %q must be an object", k)
				}
				f := cloudFindingFromMap(m, "")
				if f.ID == "" {
					f.ID = k
				}
				if flagged, ok := m["flagged_items"].([]any); ok && len(flagged) > 0 {
					if f.Status == "" {
						f.Status = "flagged"
					}
					if f.Resource == "" {
						if first, ok := flagged[0].(string); ok {
							f.Resource = first
						}
					}
				}
				cloudAppendFinding(&out, f)
			}
		default:
			return CloudNormalizedOutput{}, fmt.Errorf("findings must be an array or object")
		}
	}

	if servicesRaw, ok := top["services"]; ok {
		recognized = true
		services, ok := cloudMap(servicesRaw)
		if !ok {
			return CloudNormalizedOutput{}, fmt.Errorf("services must be an object")
		}
		serviceNames := make([]string, 0, len(services))
		for name := range services {
			serviceNames = append(serviceNames, name)
		}
		sort.Strings(serviceNames)
		for _, name := range serviceNames {
			svc, ok := cloudMap(services[name])
			if !ok {
				return CloudNormalizedOutput{}, fmt.Errorf("service %q must be an object", name)
			}
			if fv, ok := svc["findings"]; ok {
				switch x := fv.(type) {
				case map[string]any:
					keys := make([]string, 0, len(x))
					for k := range x {
						keys = append(keys, k)
					}
					sort.Strings(keys)
					for _, k := range keys {
						m, ok := cloudMap(x[k])
						if !ok {
							return CloudNormalizedOutput{}, fmt.Errorf("service %q finding %q must be an object", name, k)
						}
						f := cloudFindingFromMap(m, name)
						if f.ID == "" {
							f.ID = k
						}
						if flagged, ok := m["flagged_items"].([]any); ok && len(flagged) > 0 {
							if f.Status == "" {
								f.Status = "flagged"
							}
							if f.Resource == "" {
								if first, ok := flagged[0].(string); ok {
									f.Resource = first
								}
							}
						}
						cloudAppendFinding(&out, f)
					}
				case []any:
					findings, err := cloudFindingsFromArray(x, name)
					if err != nil {
						return CloudNormalizedOutput{}, err
					}
					for _, f := range findings {
						cloudAppendFinding(&out, f)
					}
				default:
					return CloudNormalizedOutput{}, fmt.Errorf("service %q findings has unsupported type", name)
				}
			}
			if rv, ok := svc["resources"]; ok {
				resources, err := cloudResourcesFromAny(rv, name, out.Provider)
				if err != nil {
					return CloudNormalizedOutput{}, err
				}
				for _, r := range resources {
					cloudAppendResource(&out, r)
				}
			}
		}
	}

	if rv, ok := top["resources"]; ok {
		recognized = true
		resources, err := cloudResourcesFromAny(rv, "resource", out.Provider)
		if err != nil {
			return CloudNormalizedOutput{}, err
		}
		for _, r := range resources {
			cloudAppendResource(&out, r)
		}
	}
	if !recognized {
		if cloudMapLooksLikeFinding(top) {
			cloudAppendFinding(&out, cloudFindingFromMap(top, ""))
		} else {
			return CloudNormalizedOutput{}, fmt.Errorf("unrecognized scoutsuite output")
		}
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Pacu module output
// ---------------------------------------------------------------------------

func pacuResourceType(key string) string {
	switch strings.ToLower(key) {
	case "buckets":
		return "bucket"
	case "users":
		return "user"
	case "roles":
		return "role"
	case "instances":
		return "instance"
	case "functions":
		return "function"
	case "policies":
		return "policy"
	case "groups":
		return "group"
	case "stacks":
		return "stack"
	case "secrets":
		return "secret"
	case "clusters":
		return "cluster"
	case "tables":
		return "table"
	}
	if strings.HasSuffix(key, "s") && len(key) > 1 {
		return strings.TrimSuffix(key, "s")
	}
	return key
}

func normalizePacuOutput(raw []byte) (CloudNormalizedOutput, error) {
	records, err := decodeCloudRecords(raw, true)
	if err != nil {
		return CloudNormalizedOutput{}, err
	}
	out := newCloudOutput("pacu-json")
	var flat []map[string]any
	for i, record := range records {
		switch x := record.(type) {
		case map[string]any:
			flat = append(flat, x)
		case []any:
			for j, item := range x {
				m, ok := cloudMap(item)
				if !ok {
					return CloudNormalizedOutput{}, fmt.Errorf("pacu record %d entry %d must be an object", i, j)
				}
				flat = append(flat, m)
			}
		default:
			return CloudNormalizedOutput{}, fmt.Errorf("pacu output must contain objects")
		}
	}
	recognized := false
	meta := make([]map[string]any, 0, len(flat))
	for _, rec := range flat {
		meta = append(meta, rec)
		if cloudKnownKeys(rec, "module", "status", "success", "error", "data", "results", "findings", "resources", "provider", "account_ref", "account_id", "output") {
			recognized = true
			continue
		}
		return CloudNormalizedOutput{}, fmt.Errorf("unrecognized pacu record")
	}
	if !recognized {
		return CloudNormalizedOutput{}, fmt.Errorf("unrecognized pacu output")
	}
	cloudExtractMetadata(&out, meta...)
	if out.Provider == "" {
		out.Provider = "aws"
	}
	out.Steps = len(flat)
	for _, rec := range flat {
		module := cleanParsedText(cloudMapString(rec, "module", "action"), 128)
		status := strings.ToLower(strings.TrimSpace(cloudMapString(rec, "status", "state")))
		errText := cloudMapString(rec, "error", "error_message", "message")
		if errText != "" || strings.Contains(status, "fail") || strings.Contains(status, "error") || strings.Contains(status, "denied") {
			title := errText
			if title == "" {
				title = status
			}
			if title == "" {
				title = "pacu module failed"
			}
			cloudAppendFinding(&out, CloudFinding{
				ID:       module,
				Title:    title,
				Severity: "high",
				Status:   status,
				Service:  module,
			})
		}
		if fv, ok := rec["findings"]; ok {
			findings, err := cloudFindingsFromArray(fv, module)
			if err != nil {
				return CloudNormalizedOutput{}, err
			}
			for _, f := range findings {
				cloudAppendFinding(&out, f)
			}
		}
		if rv, ok := rec["resources"]; ok {
			resources, err := cloudResourcesFromAny(rv, "resource", out.Provider)
			if err != nil {
				return CloudNormalizedOutput{}, err
			}
			for _, r := range resources {
				cloudAppendResource(&out, r)
			}
		}
		for _, dataKey := range []string{"data", "results", "output"} {
			dataRaw, ok := rec[dataKey]
			if !ok {
				continue
			}
			data, ok := cloudMap(dataRaw)
			if !ok {
				continue
			}
			keys := make([]string, 0, len(data))
			for k := range data {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				val := data[k]
				switch x := val.(type) {
				case []any, map[string]any, string:
					resources, err := cloudResourcesFromAny(x, pacuResourceType(k), out.Provider)
					if err != nil {
						return CloudNormalizedOutput{}, err
					}
					for _, r := range resources {
						cloudAppendResource(&out, r)
					}
				}
			}
		}
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Stratus Red Team detonate + cleanup JSON
// ---------------------------------------------------------------------------

func normalizeCleanupStatus(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return ""
	case "success", "succeeded", "ok", "complete", "completed", "cleaned":
		return "success"
	case "failed", "failure", "error":
		return "failed"
	case "skipped", "skip":
		return "skipped"
	default:
		return cleanParsedText(strings.ToLower(strings.TrimSpace(raw)), 64)
	}
}

func normalizeStratusOutput(raw []byte) (CloudNormalizedOutput, error) {
	records, err := decodeCloudRecords(raw, true)
	if err != nil {
		return CloudNormalizedOutput{}, err
	}
	out := newCloudOutput("stratus-json")
	out.Steps = len(records)
	if len(records) == 1 {
		if m, ok := cloudMap(records[0]); ok {
			_, hasDetonate := m["detonate"]
			_, hasCleanup := m["cleanup"]
			if hasDetonate && hasCleanup {
				out.Steps = 2
			}
		}
	}
	recognized := false
	meta := make([]map[string]any, 0, len(records))
	for i, record := range records {
		rec, ok := cloudMap(record)
		if !ok {
			return CloudNormalizedOutput{}, fmt.Errorf("stratus record %d must be an object", i)
		}
		if !cloudKnownKeys(rec, "technique_id", "technique", "provider", "account_ref", "account_id", "phase", "status", "detonate", "cleanup", "cleanup_status", "resources", "created_resources", "findings", "steps", "error") {
			return CloudNormalizedOutput{}, fmt.Errorf("unrecognized stratus record %d", i)
		}
		recognized = true
		meta = append(meta, rec)
		technique := cloudMapString(rec, "technique_id", "technique", "id")
		phase := strings.ToLower(strings.TrimSpace(cloudMapString(rec, "phase", "step")))
		status := strings.ToLower(strings.TrimSpace(cloudMapString(rec, "status", "state")))
		errText := cloudMapString(rec, "error", "error_message")

		if cs := cloudMapString(rec, "cleanup_status"); cs != "" {
			out.CleanupStatus = normalizeCleanupStatus(cs)
		}
		if cleanupRaw, ok := rec["cleanup"]; ok {
			switch x := cleanupRaw.(type) {
			case map[string]any:
				if cs := cloudMapString(x, "status", "result", "state", "cleanup_status"); cs != "" {
					out.CleanupStatus = normalizeCleanupStatus(cs)
				}
				if rv, ok := x["resources"]; ok {
					resources, err := cloudResourcesFromAny(rv, "resource", out.Provider)
					if err != nil {
						return CloudNormalizedOutput{}, err
					}
					for _, r := range resources {
						cloudAppendResource(&out, r)
					}
				}
				if fv, ok := x["findings"]; ok {
					findings, err := cloudFindingsFromArray(fv, "cleanup")
					if err != nil {
						return CloudNormalizedOutput{}, err
					}
					for _, f := range findings {
						cloudAppendFinding(&out, f)
					}
				}
				if st, ok := x["status"].(string); ok && (strings.Contains(strings.ToLower(st), "fail") || strings.Contains(strings.ToLower(st), "error")) {
					cloudAppendFinding(&out, CloudFinding{ID: technique, Title: "stratus cleanup failed", Severity: "high", Status: normalizeCleanupStatus(st), Service: "cleanup"})
				}
			case string:
				out.CleanupStatus = normalizeCleanupStatus(x)
			case bool:
				if x {
					out.CleanupStatus = "success"
				} else {
					out.CleanupStatus = "failed"
				}
			}
		}
		if phase == "cleanup" && status != "" {
			out.CleanupStatus = normalizeCleanupStatus(status)
		}
		if detonateRaw, ok := rec["detonate"]; ok {
			if det, ok := cloudMap(detonateRaw); ok {
				if rv, ok := det["resources"]; ok {
					resources, err := cloudResourcesFromAny(rv, "resource", out.Provider)
					if err != nil {
						return CloudNormalizedOutput{}, err
					}
					for _, r := range resources {
						cloudAppendResource(&out, r)
					}
				}
				if fv, ok := det["findings"]; ok {
					findings, err := cloudFindingsFromArray(fv, "detonate")
					if err != nil {
						return CloudNormalizedOutput{}, err
					}
					for _, f := range findings {
						cloudAppendFinding(&out, f)
					}
				}
				if st := cloudMapString(det, "status", "state"); strings.Contains(strings.ToLower(st), "fail") || strings.Contains(strings.ToLower(st), "error") {
					cloudAppendFinding(&out, CloudFinding{ID: technique, Title: "stratus detonate failed", Severity: "high", Status: st, Service: "detonate"})
				}
			}
		}
		for _, key := range []string{"resources", "created_resources"} {
			if rv, ok := rec[key]; ok {
				resources, err := cloudResourcesFromAny(rv, "resource", out.Provider)
				if err != nil {
					return CloudNormalizedOutput{}, err
				}
				for _, r := range resources {
					cloudAppendResource(&out, r)
				}
			}
		}
		if fv, ok := rec["findings"]; ok {
			findings, err := cloudFindingsFromArray(fv, technique)
			if err != nil {
				return CloudNormalizedOutput{}, err
			}
			for _, f := range findings {
				cloudAppendFinding(&out, f)
			}
		}
		if errText != "" || strings.Contains(status, "fail") || strings.Contains(status, "error") {
			title := errText
			if title == "" {
				title = status
			}
			if title == "" {
				title = "stratus step failed"
			}
			cloudAppendFinding(&out, CloudFinding{
				ID:       technique,
				Title:    title,
				Severity: "high",
				Status:   status,
				Service:  phase,
			})
		}
	}
	if !recognized {
		return CloudNormalizedOutput{}, fmt.Errorf("unrecognized stratus output")
	}
	cloudExtractMetadata(&out, meta...)
	if out.Provider == "" {
		for _, rec := range meta {
			if technique := cloudMapString(rec, "technique_id", "technique"); technique != "" {
				if idx := strings.IndexByte(technique, '.'); idx > 0 {
					out.Provider = cleanParsedText(strings.ToLower(technique[:idx]), 32)
					break
				}
			}
		}
	}
	if out.CleanupStatus == "" {
		out.CleanupStatus = "unknown"
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// cloud_enum JSONL
// ---------------------------------------------------------------------------

func normalizeCloudEnumOutput(raw []byte) (CloudNormalizedOutput, error) {
	records, err := decodeCloudRecords(raw, true)
	if err != nil {
		return CloudNormalizedOutput{}, err
	}
	out := newCloudOutput("cloud-enum-json")
	var flat []map[string]any
	for i, record := range records {
		switch x := record.(type) {
		case map[string]any:
			flat = append(flat, x)
		case []any:
			for j, item := range x {
				m, ok := cloudMap(item)
				if !ok {
					return CloudNormalizedOutput{}, fmt.Errorf("cloud_enum record %d entry %d must be an object", i, j)
				}
				flat = append(flat, m)
			}
		default:
			return CloudNormalizedOutput{}, fmt.Errorf("cloud_enum output must contain objects")
		}
	}
	if len(flat) == 0 {
		return CloudNormalizedOutput{}, fmt.Errorf("empty cloud_enum output")
	}
	providers := map[string]bool{}
	accountRef := ""
	for _, rec := range flat {
		if !cloudKnownKeys(rec, "provider", "cloud_provider", "cloud", "type", "service", "kind", "name", "bucket", "container", "blob", "url", "uri", "status", "region", "findings", "resources", "account_ref", "account_id") {
			return CloudNormalizedOutput{}, fmt.Errorf("unrecognized cloud_enum record")
		}
		if provider := cloudMapString(rec, "provider", "cloud_provider", "cloud"); provider != "" {
			providers[cleanParsedText(strings.ToLower(provider), 32)] = true
		}
		if accountRef == "" {
			accountRef = cloudMapString(rec, "account_ref", "account_id")
		}
	}
	if len(providers) == 1 {
		for p := range providers {
			out.Provider = p
		}
	} else if len(providers) > 1 {
		out.Provider = "multi"
	}
	out.AccountRef = cleanParsedText(accountRef, 128)
	out.Steps = len(flat)
	for _, rec := range flat {
		provider := cloudMapString(rec, "provider", "cloud_provider", "cloud")
		if fv, ok := rec["findings"]; ok {
			findings, err := cloudFindingsFromArray(fv, cloudMapString(rec, "service", "type"))
			if err != nil {
				return CloudNormalizedOutput{}, err
			}
			for _, f := range findings {
				cloudAppendFinding(&out, f)
			}
		}
		if rv, ok := rec["resources"]; ok {
			resources, err := cloudResourcesFromAny(rv, "resource", provider)
			if err != nil {
				return CloudNormalizedOutput{}, err
			}
			for _, r := range resources {
				cloudAppendResource(&out, r)
			}
		}
		if cloudKnownKeys(rec, "name", "bucket", "container", "blob", "url", "uri", "type", "service", "kind") {
			r := cloudResourceFromMap(rec, "storage", provider)
			cloudAppendResource(&out, r)
		}
		if cloudMapLooksLikeFinding(rec) && cloudKnownKeys(rec, "title", "severity", "description", "finding") {
			cloudAppendFinding(&out, cloudFindingFromMap(rec, cloudMapString(rec, "service", "type")))
		}
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Collected /work/out file parsing
// ---------------------------------------------------------------------------

func parseCloudOutputFiles(parserName string, files []CollectedFile) (any, error) {
	supported := make([]CollectedFile, 0, len(files))
	for _, f := range files {
		if !strings.HasPrefix(f.Path, "/work/out/") {
			continue
		}
		lower := strings.ToLower(f.Path)
		if !strings.HasSuffix(lower, ".json") && !strings.HasSuffix(lower, ".jsonl") {
			continue
		}
		supported = append(supported, f)
	}
	if len(supported) == 0 {
		return nil, fmt.Errorf("toolexec: no cloud JSON output files under /work/out")
	}
	sort.Slice(supported, func(i, j int) bool { return supported[i].Path < supported[j].Path })
	combined := newCloudOutput(parserName)
	for _, file := range supported {
		if len(file.Data) > cloudParserMaxInputBytes {
			combined.Malformed = true
			combined.Truncated = true
			combined.Snippet = cloudSanitizedSnippet(file.Data, parsedOutputDefaultMaxBytes)
			continue
		}
		parsed, err := normalizeCloudOutput(parserName, file.Data)
		if err != nil {
			combined.Malformed = true
			combined.Truncated = true
			if combined.Snippet == "" {
				combined.Snippet = cloudSanitizedSnippet(file.Data, parsedOutputDefaultMaxBytes)
			}
			continue
		}
		if combined.Provider == "" {
			combined.Provider = parsed.Provider
		}
		if combined.AccountRef == "" {
			combined.AccountRef = parsed.AccountRef
		}
		if combined.CleanupStatus == "" {
			combined.CleanupStatus = parsed.CleanupStatus
		}
		if parsed.CleanupStatus == "failed" {
			combined.CleanupStatus = "failed"
		}
		combined.Steps += parsed.Steps
		for _, f := range parsed.Findings {
			if len(combined.Findings) >= maxCloudFindings {
				combined.Truncated = true
				break
			}
			combined.Findings = append(combined.Findings, f)
		}
		for _, r := range parsed.Resources {
			if len(combined.Resources) >= maxCloudResources {
				combined.Truncated = true
				break
			}
			combined.Resources = append(combined.Resources, r)
		}
		if parsed.Truncated {
			combined.Truncated = true
		}
	}
	out := combined
	return out, nil
}
