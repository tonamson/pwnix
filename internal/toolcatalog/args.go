package toolcatalog

import (
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"path"
	"strconv"
	"strings"
	"unicode"
)

const (
	httpFetchDefaultMethod   = "GET"
	httpFetchDefaultMaxBytes = 1048576
	httpFetchMaxBytesLimit   = 2097152
	pocRunnerMaxArgs         = 10
	vulnxDefaultLimit        = 10
	vulnxMaxLimit            = 25
	maxWorkPathLen           = 512
	workInputPath            = "/work/input"
)

// ValidateArgs validates raw JSON arguments against the manifest input schema
// strictly and returns the decoded argument object. It is also used by callers
// that must resolve non-secret context (cloud PreviewScope) before the final
// manifest.BuildArgs call.
func (m Manifest) ValidateArgs(args json.RawMessage) (map[string]any, error) {
	if err := Validate(m); err != nil {
		return nil, fmt.Errorf("invalid manifest %q: %w", m.Name, err)
	}
	schema, err := compileInputSchema(m.InputSchema)
	if err != nil {
		return nil, err
	}
	value, err := decodeJSONValue(args)
	if err != nil {
		return nil, fmt.Errorf("args: %w", err)
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("args must be a JSON object")
	}
	if err := schema.Validate(value); err != nil {
		return nil, fmt.Errorf("args schema validation failed: %w", err)
	}
	return obj, nil
}

// BuildArgs validates args against the manifest's strict JSON schema and
// returns the complete argv: the fixed argv prefix plus tool-specific flags
// (or the interpreter argv for poc_runner). Agent-provided values are always
// separate argv elements, never shell text.
func (m Manifest) BuildArgs(args json.RawMessage, ctx ...ArgBuildContext) ([]string, error) {
	obj, err := m.ValidateArgs(args)
	if err != nil {
		return nil, err
	}
	return BuildArgs(m, obj, ctx...)
}

func builtinArgBuilder(m Manifest, obj map[string]any) ([]string, error) {
	switch m.Name {
	case gatedBashTool:
		return nil, fmt.Errorf("tool %q requires argvgate Gate validation; generic BuildArgs cannot build its argv", m.Name)
	case toolHTTPFetch:
		return m.buildHTTPFetchArgs(obj)
	case toolHTTPRequest:
		return m.buildHTTPRequestArgs(obj)
	case toolGraphQLProbe:
		return m.buildGraphQLProbeArgs(obj)
	case toolJWTTamper:
		return m.buildJWTTamperArgs(obj)
	case toolRaceSend:
		return m.buildRaceSendArgs(obj)
	case toolPocRunner:
		return m.buildPocRunnerArgs(obj)
	case toolOSVScanner:
		return m.buildOSVScannerArgs(obj)
	case toolTrivyScan:
		return m.buildTrivyScanArgs(obj)
	case toolVulnxQuery:
		return m.buildVulnxQueryArgs(obj)
	case toolVulnxScan:
		return m.buildVulnxScanArgs(obj)
	default:
		return nil, fmt.Errorf("no argument builder for tool %q", m.Name)
	}
}

func (m Manifest) buildHTTPFetchArgs(obj map[string]any) ([]string, error) {
	method := httpFetchDefaultMethod
	if raw, ok := obj["method"]; ok {
		s, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("method must be a string")
		}
		switch s {
		case "GET", "HEAD":
			method = s
		default:
			return nil, fmt.Errorf("method must be GET or HEAD; got %q", s)
		}
	}

	rawURL, ok := obj["url"].(string)
	if !ok || strings.TrimSpace(rawURL) == "" {
		return nil, fmt.Errorf("url is required")
	}
	if err := validateHTTPURL(rawURL); err != nil {
		return nil, err
	}

	maxBytes := httpFetchDefaultMaxBytes
	if raw, ok := obj["max_bytes"]; ok {
		n, err := JSONIntValue(raw)
		if err != nil {
			return nil, fmt.Errorf("max_bytes %w", err)
		}
		if n < 1 || n > httpFetchMaxBytesLimit {
			return nil, fmt.Errorf("max_bytes must be between 1 and %d; got %d", httpFetchMaxBytesLimit, n)
		}
		maxBytes = n
	}

	argv := make([]string, 0, len(m.ArgvPrefix)+6)
	argv = append(argv, m.ArgvPrefix...)
	argv = append(argv, "-X", method, "-url", rawURL, "-max-bytes", strconv.Itoa(maxBytes))
	return argv, nil
}

var httpRequestMethods = map[string]bool{
	"GET": true, "HEAD": true, "POST": true, "PUT": true,
	"DELETE": true, "PATCH": true, "OPTIONS": true,
}

// buildHTTPRequestArgs maps the http_request schema (method, url, headers[],
// body, max_bytes) to the pwnix-request binary flags. Values are validated here
// as well as by the strict manifest schema (defense in depth at the trust
// boundary); each becomes a separate argv element, never shell text.
func (m Manifest) buildHTTPRequestArgs(obj map[string]any) ([]string, error) {
	method := "GET"
	if raw, ok := obj["method"]; ok {
		s, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("method must be a string")
		}
		s = strings.ToUpper(strings.TrimSpace(s))
		if !httpRequestMethods[s] {
			return nil, fmt.Errorf("method %q not allowed", s)
		}
		method = s
	}
	rawURL, ok := obj["url"].(string)
	if !ok || strings.TrimSpace(rawURL) == "" {
		return nil, fmt.Errorf("url is required")
	}
	if err := validateHTTPURL(rawURL); err != nil {
		return nil, err
	}
	maxBytes := httpFetchDefaultMaxBytes
	if raw, ok := obj["max_bytes"]; ok {
		n, err := JSONIntValue(raw)
		if err != nil {
			return nil, fmt.Errorf("max_bytes %w", err)
		}
		if n < 1 || n > httpFetchMaxBytesLimit {
			return nil, fmt.Errorf("max_bytes must be between 1 and %d; got %d", httpFetchMaxBytesLimit, n)
		}
		maxBytes = n
	}
	argv := make([]string, 0, len(m.ArgvPrefix)+12)
	argv = append(argv, m.ArgvPrefix...)
	argv = append(argv, "-X", method, "-url", rawURL)
	if raw, ok := obj["headers"]; ok {
		arr, ok := raw.([]any)
		if !ok {
			return nil, fmt.Errorf("headers must be an array")
		}
		for _, h := range arr {
			hs, ok := h.(string)
			if !ok {
				return nil, fmt.Errorf("each header must be a string")
			}
			if strings.ContainsAny(hs, "\r\n") {
				return nil, fmt.Errorf("header must not contain CR or LF")
			}
			if i := strings.IndexByte(hs, ':'); i <= 0 {
				return nil, fmt.Errorf("header %q must be 'Name: Value'", hs)
			}
			argv = append(argv, "-H", hs)
		}
	}
	if raw, ok := obj["body"]; ok {
		bs, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("body must be a string")
		}
		if bs != "" {
			argv = append(argv, "-data", bs)
		}
	}
	argv = append(argv, "-max-bytes", strconv.Itoa(maxBytes))
	return argv, nil
}

// graphqlIntrospectionBody is the standard GraphQL introspection query, compact
// but enough to surface the query/mutation roots, every type and its fields and
// argument types — the attack surface an analyst needs to plan GraphQL abuse.
const graphqlIntrospectionBody = `{"query":"query IntrospectionQuery { __schema { queryType { name } mutationType { name } subscriptionType { name } types { kind name description fields(includeDeprecated: true) { name args { name type { kind name ofType { kind name } } } type { kind name ofType { kind name } } } inputFields { name } enumValues { name } } } }"}`

// buildGraphQLProbeArgs reuses the pwnix-request binary (via argv_prefix) to POST
// the canned introspection query to a GraphQL endpoint; optional caller headers
// carry auth. No dedicated binary is needed.
func (m Manifest) buildGraphQLProbeArgs(obj map[string]any) ([]string, error) {
	rawURL, ok := obj["url"].(string)
	if !ok || strings.TrimSpace(rawURL) == "" {
		return nil, fmt.Errorf("url is required")
	}
	if err := validateHTTPURL(rawURL); err != nil {
		return nil, err
	}
	maxBytes := httpFetchDefaultMaxBytes
	if raw, ok := obj["max_bytes"]; ok {
		n, err := JSONIntValue(raw)
		if err != nil {
			return nil, fmt.Errorf("max_bytes %w", err)
		}
		if n < 1 || n > httpFetchMaxBytesLimit {
			return nil, fmt.Errorf("max_bytes must be between 1 and %d; got %d", httpFetchMaxBytesLimit, n)
		}
		maxBytes = n
	}
	argv := make([]string, 0, len(m.ArgvPrefix)+12)
	argv = append(argv, m.ArgvPrefix...)
	argv = append(argv, "-X", "POST", "-url", rawURL, "-H", "Content-Type: application/json")
	if raw, ok := obj["headers"]; ok {
		arr, ok := raw.([]any)
		if !ok {
			return nil, fmt.Errorf("headers must be an array")
		}
		for _, h := range arr {
			hs, ok := h.(string)
			if !ok {
				return nil, fmt.Errorf("each header must be a string")
			}
			if strings.ContainsAny(hs, "\r\n") {
				return nil, fmt.Errorf("header must not contain CR or LF")
			}
			if i := strings.IndexByte(hs, ':'); i <= 0 {
				return nil, fmt.Errorf("header %q must be 'Name: Value'", hs)
			}
			argv = append(argv, "-H", hs)
		}
	}
	argv = append(argv, "-data", graphqlIntrospectionBody, "-max-bytes", strconv.Itoa(maxBytes))
	return argv, nil
}

// buildJWTTamperArgs maps the jwt_tamper schema to pwnix-jwt flags. The strict
// manifest schema validates the op/alg enums and value types; each value is a
// separate argv element.
func (m Manifest) buildJWTTamperArgs(obj map[string]any) ([]string, error) {
	argv := make([]string, 0, len(m.ArgvPrefix)+16)
	argv = append(argv, m.ArgvPrefix...)
	strFlag := func(key, flag string) error {
		if raw, ok := obj[key]; ok {
			s, ok := raw.(string)
			if !ok {
				return fmt.Errorf("%s must be a string", key)
			}
			if s != "" {
				argv = append(argv, flag, s)
			}
		}
		return nil
	}
	for _, kf := range [][2]string{{"token", "-token"}, {"op", "-op"}, {"alg", "-alg"}, {"secret", "-secret"}, {"kid", "-kid"}} {
		if err := strFlag(kf[0], kf[1]); err != nil {
			return nil, err
		}
	}
	if raw, ok := obj["set"]; ok {
		arr, ok := raw.([]any)
		if !ok {
			return nil, fmt.Errorf("set must be an array")
		}
		for _, it := range arr {
			s, ok := it.(string)
			if !ok {
				return nil, fmt.Errorf("each set entry must be a string")
			}
			if i := strings.IndexByte(s, '='); i <= 0 {
				return nil, fmt.Errorf("set entry %q must be name=value", s)
			}
			argv = append(argv, "-set", s)
		}
	}
	return argv, nil
}

var raceSendMethods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "DELETE": true, "PATCH": true,
}

// buildRaceSendArgs maps the race_send schema to pwnix-race flags. The strict
// schema validates the method enum and count bounds; this re-checks at the
// boundary (defense in depth).
func (m Manifest) buildRaceSendArgs(obj map[string]any) ([]string, error) {
	rawURL, ok := obj["url"].(string)
	if !ok || strings.TrimSpace(rawURL) == "" {
		return nil, fmt.Errorf("url is required")
	}
	if err := validateHTTPURL(rawURL); err != nil {
		return nil, err
	}
	argv := make([]string, 0, len(m.ArgvPrefix)+16)
	argv = append(argv, m.ArgvPrefix...)
	method := "POST"
	if raw, ok := obj["method"]; ok {
		s, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("method must be a string")
		}
		method = strings.ToUpper(s)
	}
	if !raceSendMethods[method] {
		return nil, fmt.Errorf("unsupported method %q", method)
	}
	argv = append(argv, "-X", method, "-url", rawURL)
	if raw, ok := obj["headers"]; ok {
		arr, ok := raw.([]any)
		if !ok {
			return nil, fmt.Errorf("headers must be an array")
		}
		for _, h := range arr {
			hs, ok := h.(string)
			if !ok {
				return nil, fmt.Errorf("each header must be a string")
			}
			if strings.ContainsAny(hs, "\r\n") {
				return nil, fmt.Errorf("header must not contain CR or LF")
			}
			if i := strings.IndexByte(hs, ':'); i <= 0 {
				return nil, fmt.Errorf("header %q must be 'Name: Value'", hs)
			}
			argv = append(argv, "-H", hs)
		}
	}
	if raw, ok := obj["body"]; ok {
		s, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("body must be a string")
		}
		if s != "" {
			argv = append(argv, "-data", s)
		}
	}
	count := 20
	if raw, ok := obj["count"]; ok {
		n, err := JSONIntValue(raw)
		if err != nil {
			return nil, fmt.Errorf("count %w", err)
		}
		if n < 1 || n > 50 {
			return nil, fmt.Errorf("count must be between 1 and 50; got %d", n)
		}
		count = n
	}
	argv = append(argv, "-n", strconv.Itoa(count))
	if raw, ok := obj["timeout_s"]; ok {
		n, err := JSONIntValue(raw)
		if err != nil {
			return nil, fmt.Errorf("timeout_s %w", err)
		}
		if n < 1 || n > 30 {
			return nil, fmt.Errorf("timeout_s must be between 1 and 30; got %d", n)
		}
		argv = append(argv, "-timeout-s", strconv.Itoa(n))
	}
	return argv, nil
}

func (m Manifest) buildPocRunnerArgs(obj map[string]any) ([]string, error) {
	artifactID, ok := obj["script_artifact_id"].(string)
	if !ok || strings.TrimSpace(artifactID) == "" {
		return nil, fmt.Errorf("script_artifact_id is required")
	}
	interpreter, ok := obj["interpreter"].(string)
	if !ok {
		return nil, fmt.Errorf("interpreter must be a string")
	}
	switch interpreter {
	case "python3", "bash":
	default:
		return nil, fmt.Errorf("interpreter must be python3 or bash; got %q", interpreter)
	}

	argv := []string{interpreter, m.Binary}
	if raw, ok := obj["args"]; ok {
		items, ok := raw.([]any)
		if !ok {
			return nil, fmt.Errorf("args must be an array of strings")
		}
		if len(items) > pocRunnerMaxArgs {
			return nil, fmt.Errorf("args must contain at most %d items; got %d", pocRunnerMaxArgs, len(items))
		}
		for i, item := range items {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("args[%d] must be a string", i)
			}
			argv = append(argv, s)
		}
	}
	if raw, ok := obj["timeout_s"]; ok {
		t, err := JSONIntValue(raw)
		if err != nil {
			return nil, fmt.Errorf("timeout_s %w", err)
		}
		if t < 1 || t > m.TimeoutMaxS {
			return nil, fmt.Errorf("timeout_s must be between 1 and %d; got %d", m.TimeoutMaxS, t)
		}
	}
	return argv, nil
}

func validateArtifactIDField(obj map[string]any) (string, error) {
	rawID, ok := obj["input_artifact_id"].(string)
	if !ok || strings.TrimSpace(rawID) == "" {
		return "", fmt.Errorf("input_artifact_id is required")
	}
	if rawID != strings.TrimSpace(rawID) {
		return "", fmt.Errorf("input_artifact_id must not contain leading or trailing whitespace")
	}
	for _, r := range rawID {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-':
		default:
			return "", fmt.Errorf("input_artifact_id contains unsupported character %q", r)
		}
	}
	if len(rawID) > 128 {
		return "", fmt.Errorf("input_artifact_id exceeds 128 characters")
	}
	return rawID, nil
}

func (m Manifest) buildOSVScannerArgs(obj map[string]any) ([]string, error) {
	if _, err := validateArtifactIDField(obj); err != nil {
		return nil, err
	}
	kind := "source"
	if raw, ok := obj["kind"]; ok {
		s, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("kind must be a string")
		}
		switch s {
		case "source", "lockfile":
			kind = s
		default:
			return nil, fmt.Errorf("kind must be source or lockfile; got %q", s)
		}
	}
	recursive := false
	if raw, ok := obj["recursive"]; ok {
		v, ok := raw.(bool)
		if !ok {
			return nil, fmt.Errorf("recursive must be a boolean")
		}
		recursive = v
	}
	if kind == "lockfile" && recursive {
		return nil, fmt.Errorf("recursive is only valid for source scans")
	}

	argv := make([]string, 0, len(m.ArgvPrefix)+4)
	argv = append(argv, m.ArgvPrefix...)
	if recursive {
		argv = append(argv, "--recursive")
	}
	if kind == "lockfile" {
		argv = append(argv, "--lockfile", workInputPath)
	} else {
		argv = append(argv, workInputPath)
	}
	return argv, nil
}

func (m Manifest) buildTrivyScanArgs(obj map[string]any) ([]string, error) {
	if _, err := validateArtifactIDField(obj); err != nil {
		return nil, err
	}
	argv := make([]string, 0, len(m.ArgvPrefix)+5)
	argv = append(argv, m.ArgvPrefix...)
	if raw, ok := obj["severity"]; ok {
		s, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("severity must be a string")
		}
		switch s {
		case "critical", "high", "medium", "low":
			argv = append(argv, "--severity", s)
		default:
			return nil, fmt.Errorf("severity must be critical, high, medium or low; got %q", s)
		}
	}
	if raw, ok := obj["ignore_unfixed"]; ok {
		v, ok := raw.(bool)
		if !ok {
			return nil, fmt.Errorf("ignore_unfixed must be a boolean")
		}
		if v {
			argv = append(argv, "--ignore-unfixed")
		}
	}
	argv = append(argv, workInputPath)
	return argv, nil
}

func (m Manifest) buildVulnxQueryArgs(obj map[string]any) ([]string, error) {
	query, ok := obj["query"].(string)
	if !ok || strings.TrimSpace(query) == "" {
		return nil, fmt.Errorf("query is required")
	}
	for _, r := range query {
		if unicode.IsControl(r) {
			return nil, fmt.Errorf("query must not contain control characters")
		}
	}
	if strings.HasPrefix(query, "-") || strings.HasPrefix(strings.TrimSpace(query), "-") {
		return nil, fmt.Errorf("query must not start with %q", "-")
	}
	limit := vulnxDefaultLimit
	if raw, ok := obj["limit"]; ok {
		n, err := JSONIntValue(raw)
		if err != nil {
			return nil, fmt.Errorf("limit %w", err)
		}
		if n < 1 || n > vulnxMaxLimit {
			return nil, fmt.Errorf("limit must be between 1 and %d; got %d", vulnxMaxLimit, n)
		}
		limit = n
	}
	argv := make([]string, 0, len(m.ArgvPrefix)+8)
	argv = append(argv, m.ArgvPrefix...)
	argv = append(argv, "search", "--limit", strconv.Itoa(limit))
	if raw, ok := obj["severity"]; ok {
		s, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("severity must be a string")
		}
		switch s {
		case "critical", "high", "medium", "low":
			argv = append(argv, "--severity", s)
		default:
			return nil, fmt.Errorf("severity must be critical, high, medium or low; got %q", s)
		}
	}
	if raw, ok := obj["kev_only"]; ok {
		v, ok := raw.(bool)
		if !ok {
			return nil, fmt.Errorf("kev_only must be a boolean")
		}
		if v {
			argv = append(argv, "--kev=true")
		}
	}
	argv = append(argv, query)
	return argv, nil
}

func (m Manifest) buildVulnxScanArgs(obj map[string]any) ([]string, error) {
	if _, err := validateArtifactIDField(obj); err != nil {
		return nil, err
	}
	argv := make([]string, 0, len(m.ArgvPrefix)+1)
	argv = append(argv, m.ArgvPrefix...)
	argv = append(argv, workInputPath)
	return argv, nil
}

// validateWorkPath ensures a scan path is a clean absolute path confined to
// the sandbox /work volume and uses a conservative character set (matching the
// manifest schema). It never performs shell interpolation.
func validateWorkPath(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("path is required")
	}
	if len(raw) > maxWorkPathLen {
		return "", fmt.Errorf("path exceeds %d characters", maxWorkPathLen)
	}
	if strings.ContainsAny(raw, " \t\r\n\x00") {
		return "", fmt.Errorf("path must not contain whitespace or control characters")
	}
	if path.Clean(raw) != raw {
		return "", fmt.Errorf("path must be a clean absolute path")
	}
	if raw != workMountTarget && !strings.HasPrefix(raw, workMountTarget+"/") {
		return "", fmt.Errorf("path must be under %s", workMountTarget)
	}
	for _, r := range raw {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '/' || r == '.' || r == '_' || r == '-' || r == '+' || r == '@' || r == '=' || r == ',':
		default:
			return "", fmt.Errorf("path contains unsupported character %q", r)
		}
	}
	return raw, nil
}

func validateHTTPURL(raw string) error {
	if raw == "" {
		return fmt.Errorf("url is required")
	}
	if strings.ContainsAny(raw, " \t\r\n") {
		return fmt.Errorf("url must not contain whitespace")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("url is invalid: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("url scheme must be http or https; got %q", u.Scheme)
	}
	if u.Opaque != "" || u.Hostname() == "" {
		return fmt.Errorf("url must include a host")
	}
	return nil
}

// JSONIntValue decodes an integer-valued JSON number (json.Number or float64),
// accepting integral representations such as 10.0 consistently across callers.
func JSONIntValue(v any) (int, error) {
	switch n := v.(type) {
	case json.Number:
		if i, err := strconv.ParseInt(n.String(), 10, 64); err == nil {
			return int(i), nil
		}
		f, err := n.Float64()
		if err != nil || math.Trunc(f) != f || f < -2147483648 || f > 2147483647 {
			return 0, fmt.Errorf("must be an integer")
		}
		return int(f), nil
	case float64:
		if math.Trunc(n) != n || n < -2147483648 || n > 2147483647 {
			return 0, fmt.Errorf("must be an integer")
		}
		return int(n), nil
	default:
		return 0, fmt.Errorf("must be an integer")
	}
}
