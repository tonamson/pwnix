// Package detection ingests and validates defensive detection content.
//
// It is purple-team (blue-team facing) only: it parses SigmaHQ detection rules,
// maps them to verified MITRE ATT&CK technique IDs, and converts them into the
// existing U2 knowledge-base pack envelope so operators can search detection
// coverage. It performs no target-facing action, opens no network connection,
// and executes nothing. Live rule fetching is an explicit, gated operator step
// (see cmd/pwnixsigmafetch); this package only parses bytes already on disk.
package detection

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	yaml "go.yaml.in/yaml/v3"
)

// MaxSigmaBytes caps one Sigma rule document (256 KiB). Oversize input is
// rejected before parsing.
const MaxSigmaBytes = 256 << 10

// MaxRuleContentBytes mirrors the U2 KB detection-rule content limit
// (curator.validateKBPack caps detection_rules[].content at 16 KiB). A Sigma
// rule whose raw YAML exceeds this cannot be ingested and is skipped, never
// truncated.
const MaxRuleContentBytes = 16 * 1024

var (
	// ErrInvalidSigma covers malformed YAML, oversize input and missing
	// required fields.
	ErrInvalidSigma = errors.New("detection: invalid sigma rule")
	// ErrNoAttackTag means the rule carries no `attack.tNNNN` technique tag.
	ErrNoAttackTag = errors.New("detection: sigma rule has no ATT&CK technique tag")
	// ErrUnsupportedSigma means the rule uses a feature the bounded matcher
	// cannot evaluate. The wrapped message names the exact reason.
	ErrUnsupportedSigma = errors.New("detection: unsupported sigma rule")
)

// Rule is one parsed Sigma detection rule.
type Rule struct {
	ID          string
	Title       string
	Description string
	Level       string
	Status      string
	Author      string
	Date        string
	License     string
	LogSource   map[string]any
	Detection   map[string]any
	Tags        []string
	References  []string
	RawYAML     []byte
	SHA256      string
}

// attackTechniqueTag matches a Sigma `attack.tNNNN` or `attack.tNNNN.SSS`
// technique tag (case-insensitive on input; normalized to uppercase).
var attackTechniqueTag = regexp.MustCompile(`^attack\.t(\d{4})(\.\d{3})?$`)

// supportedModifiers are the Sigma field modifiers the bounded matcher
// (internal/detection/matcher.go, M9 Task 11) can evaluate. Anything else is
// reported unsupported so the rule is skipped rather than silently mismatched.
var supportedModifiers = map[string]bool{
	"contains":   true,
	"startswith": true,
	"endswith":   true,
	"re":         true,
	"all":        true,
	"exists":     true,
}

// ParseSigma strictly parses one Sigma rule document. It enforces the size cap,
// requires title/id/level/logsource/detection, requires at least one ATT&CK
// technique tag, and rejects control characters and invalid UTF-8.
func ParseSigma(data []byte) (Rule, error) {
	if len(data) == 0 {
		return Rule{}, fmt.Errorf("%w: empty document", ErrInvalidSigma)
	}
	if len(data) > MaxSigmaBytes {
		return Rule{}, fmt.Errorf("%w: %d bytes exceeds max %d", ErrInvalidSigma, len(data), MaxSigmaBytes)
	}
	if !utf8.Valid(data) {
		return Rule{}, fmt.Errorf("%w: not valid UTF-8", ErrInvalidSigma)
	}

	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return Rule{}, fmt.Errorf("%w: yaml decode: %v", ErrInvalidSigma, err)
	}
	if doc == nil {
		return Rule{}, fmt.Errorf("%w: document is not a mapping", ErrInvalidSigma)
	}

	r := Rule{
		ID:          asString(doc["id"]),
		Title:       asString(doc["title"]),
		Description: asString(doc["description"]),
		Level:       asString(doc["level"]),
		Status:      asString(doc["status"]),
		Author:      asString(doc["author"]),
		Date:        asString(doc["date"]),
		License:     asString(doc["license"]),
		LogSource:   asStringMap(doc["logsource"]),
		Detection:   asStringMap(doc["detection"]),
		Tags:        asStringSlice(doc["tags"]),
		References:  asStringSlice(doc["references"]),
	}
	r.RawYAML = append([]byte(nil), data...)
	sum := sha256.Sum256(data)
	r.SHA256 = hex.EncodeToString(sum[:])

	for field, v := range map[string]string{"title": r.Title, "id": r.ID, "level": r.Level} {
		if strings.TrimSpace(v) == "" {
			return Rule{}, fmt.Errorf("%w: missing %s", ErrInvalidSigma, field)
		}
		if err := assertPrintable(field, v); err != nil {
			return Rule{}, err
		}
	}
	if len(r.LogSource) == 0 {
		return Rule{}, fmt.Errorf("%w: missing logsource", ErrInvalidSigma)
	}
	if len(r.Detection) == 0 {
		return Rule{}, fmt.Errorf("%w: missing detection", ErrInvalidSigma)
	}
	if _, ok := r.Detection["condition"]; !ok {
		return Rule{}, fmt.Errorf("%w: detection has no condition", ErrInvalidSigma)
	}

	ids, err := AttackTechniqueIDs(r)
	if err != nil {
		return Rule{}, err
	}
	if len(ids) == 0 {
		return Rule{}, ErrNoAttackTag
	}
	return r, nil
}

// AttackTechniqueIDs extracts the uppercase, de-duplicated, sorted MITRE ATT&CK
// technique IDs from the rule's `attack.tNNNN[.SSS]` tags. A tag that begins
// `attack.t` but is not a well-formed technique id is a validation error.
func AttackTechniqueIDs(r Rule) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, tag := range r.Tags {
		norm := strings.ToLower(strings.TrimSpace(tag))
		if !strings.HasPrefix(norm, "attack.t") {
			continue
		}
		m := attackTechniqueTag.FindStringSubmatch(norm)
		if m == nil {
			return nil, fmt.Errorf("%w: malformed ATT&CK tag %q", ErrInvalidSigma, tag)
		}
		id := "T" + m[1] + strings.ToUpper(m[2])
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out, nil
}

// Supported reports whether the bounded matcher can evaluate the rule. It
// returns ErrUnsupportedSigma with an exact reason for aggregation conditions,
// the `near` keyword, and unsupported field modifiers (base64offset, fieldref,
// cidr, etc.). Supported rules use only plain equality and the modifiers in
// supportedModifiers.
func Supported(r Rule) error {
	if len(r.RawYAML) > MaxRuleContentBytes {
		return fmt.Errorf("%w: rule content exceeds %d bytes", ErrUnsupportedSigma, MaxRuleContentBytes)
	}
	for key, val := range r.Detection {
		if key == "condition" {
			if err := supportedCondition(val); err != nil {
				return err
			}
			continue
		}
		if err := supportedSelection(key, val); err != nil {
			return err
		}
	}
	return nil
}

func supportedCondition(val any) error {
	conds := asStringSlice(val)
	if s, ok := val.(string); ok {
		conds = []string{s}
	}
	for _, c := range conds {
		lc := strings.ToLower(c)
		if strings.Contains(lc, "|") {
			return fmt.Errorf("%w: aggregation condition", ErrUnsupportedSigma)
		}
		if containsWord(lc, "near") {
			return fmt.Errorf("%w: temporal `near` condition", ErrUnsupportedSigma)
		}
		for _, agg := range []string{"count(", "sum(", "min(", "max(", "avg("} {
			if strings.Contains(lc, agg) {
				return fmt.Errorf("%w: aggregation function %q", ErrUnsupportedSigma, strings.TrimSuffix(agg, "("))
			}
		}
	}
	return nil
}

func supportedSelection(key string, val any) error {
	switch v := val.(type) {
	case map[string]any:
		for field := range v {
			if err := supportedField(field); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range v {
			if m, ok := item.(map[string]any); ok {
				for field := range m {
					if err := supportedField(field); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

func supportedField(field string) error {
	parts := strings.Split(field, "|")
	if len(parts) == 1 {
		return nil
	}
	for _, mod := range parts[1:] {
		mod = strings.ToLower(strings.TrimSpace(mod))
		if mod == "" {
			continue
		}
		if !supportedModifiers[mod] {
			return fmt.Errorf("%w: field modifier %q", ErrUnsupportedSigma, mod)
		}
	}
	return nil
}

func containsWord(s, word string) bool {
	for _, tok := range strings.FieldsFunc(s, func(r rune) bool {
		return !(r == '_' || ('a' <= r && r <= 'z') || ('A' <= r && r <= 'Z') || ('0' <= r && r <= '9'))
	}) {
		if tok == word {
			return true
		}
	}
	return false
}

func assertPrintable(field, v string) error {
	if !utf8.ValidString(v) {
		return fmt.Errorf("%w: %s is not valid UTF-8", ErrInvalidSigma, field)
	}
	for _, r := range v {
		if r == 0 || r == 0x7f || (r < 0x20 && r != '\n' && r != '\r' && r != '\t') {
			return fmt.Errorf("%w: %s contains control characters", ErrInvalidSigma, field)
		}
	}
	return nil
}

func asString(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case int:
		return fmt.Sprintf("%d", t)
	case int64:
		return fmt.Sprintf("%d", t)
	case float64:
		return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%f", t), "0"), ".")
	case bool:
		return fmt.Sprintf("%t", t)
	default:
		return ""
	}
}

func asStringSlice(v any) []string {
	switch t := v.(type) {
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			if s := asString(item); s != "" {
				out = append(out, s)
			}
		}
		return out
	case string:
		if s := strings.TrimSpace(t); s != "" {
			return []string{s}
		}
	}
	return nil
}

func asStringMap(v any) map[string]any {
	switch t := v.(type) {
	case map[string]any:
		return t
	case map[any]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[asString(k)] = val
		}
		return out
	}
	return nil
}
