package toolcatalog

import (
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"
)

const (
	httpFetchDefaultMethod   = "GET"
	httpFetchDefaultMaxBytes = 1048576
	httpFetchMaxBytesLimit   = 2097152
	pocRunnerMaxArgs         = 10
)

// BuildArgs validates args against the manifest's strict JSON schema and
// returns the complete argv: the fixed argv prefix plus tool-specific flags
// (or the interpreter argv for poc_runner). Agent-provided values are always
// separate argv elements, never shell text.
func (m Manifest) BuildArgs(args json.RawMessage) ([]string, error) {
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
	switch m.Name {
	case toolHTTPFetch:
		return m.buildHTTPFetchArgs(obj)
	case toolPocRunner:
		return m.buildPocRunnerArgs(obj)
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
