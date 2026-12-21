package toolexec

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"pwnix/internal/intel"
	"pwnix/internal/toolcatalog"
)

const (
	phase3ParserMaxInputBytes = 4 << 20
	phase3SnippetSampleBytes  = 4096
	maxPhase3SnippetRunes     = 512
	maxPhase3Actions          = 16
	maxPhase3SummaryKeys      = 32
	maxPhase3SummaryRunes     = 512
	maxPhase3Evidence         = 100
	maxPhase3EvidenceRunes    = 512
)

// Phase3NormalizedOutput is the strict normalized parser output for Phase 3
// ephemeral tools. Secrets, tickets, hashes and cracked plaintext are redacted
// before this value is encoded/stored.
type Phase3NormalizedOutput struct {
	Tool      string         `json:"tool"`
	Actions   []string       `json:"actions"`
	Summary   map[string]any `json:"summary"`
	Evidence  []string       `json:"evidence"`
	Redacted  bool           `json:"redacted"`
	Truncated bool           `json:"truncated,omitempty"`
	Malformed bool           `json:"malformed,omitempty"`
	Snippet   string         `json:"snippet,omitempty"`
}

const phase3RedactedMarker = "[REDACTED]"

var (
	phase3SecretKVRe     = regexp.MustCompile(`(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|ntlm|lm|nthash|aes256|aes128|des|rc4|session[_-]?key|ticket|kirbi|ccache|kerberos|hash)\s*[:=]\s*)(?:\[REDACTED\]|%5BREDACTED%5D|"[^"]*"|'[^']*'|[^\s,;\]}]+)`)
	phase3KerberosHashRe = regexp.MustCompile(`(?i)\$krb5(?:asrep|tgs|tgt)\$[^\s"']+`)
	phase3Base64BlobRe   = regexp.MustCompile(`[A-Za-z0-9+/]{80,}={0,2}`)
	phase3HexSecretRe    = regexp.MustCompile(`\b[A-Fa-f0-9]{32,}\b`)
	phase3PEMRe          = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`)
)

func init() {
	parsers := map[string]string{
		"metasploit-json":    "metasploit-json",
		"hashcat-json":       "hashcat-json",
		"atomic-json":        "atomic-json",
		"rubeus-json":        "rubeus-json",
		"mimikatz-json":      "mimikatz-json",
		"sharphound-json":    "sharphound-json",
		"sharphound-summary": "sharphound-json",
	}
	for parserName, tool := range parsers {
		name, toolName := parserName, tool
		if err := RegisterParser(name, func(input []byte, maxBytes int) (string, bool) {
			return parsePhase3Stdout(toolName, input, maxBytes)
		}); err != nil {
			panic(fmt.Sprintf("toolexec: register phase3 parser %s: %v", name, err))
		}
	}
	for toolName, parserName := range map[string]string{
		"metasploit_run":  "metasploit-json",
		"hashcat_crack":   "hashcat-json",
		"atomic_run":      "atomic-json",
		"rubeus_action":   "rubeus-json",
		"mimikatz_action": "mimikatz-json",
	} {
		tool, parser := toolName, parserName
		if err := RegisterFileParser(tool, func(files []CollectedFile) (any, error) {
			return parsePhase3OutputFiles(parser, files)
		}); err != nil {
			panic(fmt.Sprintf("toolexec: register phase3 file parser %s: %v", tool, err))
		}
	}
	for _, tool := range []string{"metasploit_run", "hashcat_crack", "atomic_run", "rubeus_action", "mimikatz_action"} {
		toolName := tool
		if err := RegisterCollectFiles(toolName, func(toolcatalog.Manifest, map[string]any) ([]string, error) {
			return []string{"/work/out"}, nil
		}); err != nil {
			panic(fmt.Sprintf("toolexec: register phase3 collect files %s: %v", toolName, err))
		}
	}
}

func newPhase3Output(tool string) Phase3NormalizedOutput {
	return Phase3NormalizedOutput{
		Tool:     tool,
		Actions:  []string{},
		Summary:  map[string]any{},
		Evidence: []string{},
	}
}

func redactPhase3String(s string) (string, bool) {
	if s == "" {
		return s, false
	}
	original := s
	out := intel.RedactSecrets(s, nil)
	out = phase3PEMRe.ReplaceAllString(out, phase3RedactedMarker)
	out = phase3KerberosHashRe.ReplaceAllString(out, phase3RedactedMarker)
	out = phase3SecretKVRe.ReplaceAllStringFunc(out, func(match string) string {
		if strings.Contains(match, phase3RedactedMarker) || strings.Contains(strings.ToUpper(match), "%5BREDACTED%5D") {
			return match
		}
		return phase3SecretKVRe.ReplaceAllString(match, "${1}"+phase3RedactedMarker)
	})
	out = phase3HexSecretRe.ReplaceAllString(out, phase3RedactedMarker)
	out = phase3Base64BlobRe.ReplaceAllString(out, phase3RedactedMarker)
	return out, out != original
}

func sanitizePhase3Text(s string, maxRunes int) (string, bool) {
	s = strings.ToValidUTF8(s, "")
	redacted, changed := redactPhase3String(s)
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return ' '
		case r < 0x20 || r == 0x7f:
			return -1
		default:
			return r
		}
	}, redacted)
	s = strings.Join(strings.Fields(s), " ")
	if maxRunes > 0 && utf8.RuneCountInString(s) > maxRunes {
		runes := []rune(s)
		s = string(runes[:maxRunes-1]) + "…"
		changed = true
	}
	return s, changed
}

func parsePhase3Stdout(tool string, input []byte, maxBytes int) (string, bool) {
	if len(bytes.TrimSpace(input)) == 0 {
		return "", false
	}
	if maxBytes <= 0 {
		maxBytes = parsedOutputDefaultMaxBytes
	}
	if len(input) > phase3ParserMaxInputBytes {
		return phase3FallbackOutput(tool, input, maxBytes), true
	}
	value, ok := strictDecodePhase3JSON(input)
	if !ok {
		return phase3FallbackOutput(tool, input, maxBytes), true
	}
	out, err := normalizePhase3Output(tool, value)
	if err != nil {
		return phase3FallbackOutput(tool, input, maxBytes), true
	}
	encoded, ok := encodePhase3Output(out, maxBytes)
	if !ok {
		return phase3FallbackOutput(tool, input, maxBytes), true
	}
	return encoded, true
}

func strictDecodePhase3JSON(raw []byte) (any, bool) {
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

func encodePhase3Output(out Phase3NormalizedOutput, maxBytes int) (string, bool) {
	if out.Actions == nil {
		out.Actions = []string{}
	}
	if out.Summary == nil {
		out.Summary = map[string]any{}
	}
	if out.Evidence == nil {
		out.Evidence = []string{}
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		return "", false
	}
	if maxBytes <= 0 || len(encoded) <= maxBytes {
		return string(encoded), true
	}
	out.Truncated = true
	for len(encoded) > maxBytes && len(out.Evidence) > 0 {
		out.Evidence = out.Evidence[:len(out.Evidence)-1]
		encoded, err = json.Marshal(out)
		if err != nil {
			return "", false
		}
	}
	for len(encoded) > maxBytes && len(out.Actions) > 0 {
		out.Actions = out.Actions[:len(out.Actions)-1]
		encoded, err = json.Marshal(out)
		if err != nil {
			return "", false
		}
	}
	for len(encoded) > maxBytes && len(out.Summary) > 0 {
		// Drop one summary entry (deterministic order not required for bound).
		for key := range out.Summary {
			delete(out.Summary, key)
			break
		}
		encoded, err = json.Marshal(out)
		if err != nil {
			return "", false
		}
	}
	return string(encoded), len(encoded) <= maxBytes || maxBytes <= 0
}

func phase3SanitizedSnippet(input []byte, maxBytes int) (string, bool) {
	sample := input
	if len(sample) > phase3SnippetSampleBytes {
		sample = sample[:phase3SnippetSampleBytes]
	}
	maxRunes := maxPhase3SnippetRunes
	if maxBytes > 0 {
		limit := maxBytes / 4
		if limit < 16 {
			limit = 16
		}
		if limit < maxRunes {
			maxRunes = limit
		}
	}
	return sanitizePhase3Text(string(sample), maxRunes)
}

func phase3FallbackOutput(tool string, input []byte, maxBytes int) string {
	out := newPhase3Output(tool)
	out.Truncated = true
	out.Malformed = true
	snippet, redacted := phase3SanitizedSnippet(input, maxBytes)
	out.Snippet = snippet
	out.Redacted = redacted
	encoded, err := json.Marshal(out)
	if err == nil && (maxBytes <= 0 || len(encoded) <= maxBytes) {
		return string(encoded)
	}
	snippetRunes := []rune(out.Snippet)
	for len(snippetRunes) > 0 {
		if len(snippetRunes) <= 1 {
			break
		}
		snippetRunes = snippetRunes[:len(snippetRunes)/2]
		out.Snippet = string(snippetRunes)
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
	if maxBytes >= len(`{"tool":"`+tool+`","actions":[],"summary":{},"evidence":[],"redacted":true,"truncated":true,"malformed":true}`) {
		return `{"tool":"` + tool + `","actions":[],"summary":{},"evidence":[],"redacted":true,"truncated":true,"malformed":true}`
	}
	if maxBytes >= len(`{"truncated":true,"malformed":true}`) {
		return `{"truncated":true,"malformed":true}`
	}
	return `{}`
}

func normalizePhase3Output(tool string, value any) (Phase3NormalizedOutput, error) {
	obj, ok := value.(map[string]any)
	if !ok {
		return Phase3NormalizedOutput{}, fmt.Errorf("phase3 output must be a JSON object")
	}
	switch tool {
	case "metasploit-json":
		return normalizeMetasploitOutput(obj)
	case "hashcat-json":
		return normalizeHashcatOutput(obj)
	case "atomic-json":
		return normalizeAtomicOutput(obj)
	case "rubeus-json":
		return normalizeRubeusOutput(obj)
	case "mimikatz-json":
		return normalizeMimikatzOutput(obj)
	case "sharphound-json":
		return normalizeSharpHoundOutput(obj)
	default:
		return Phase3NormalizedOutput{}, fmt.Errorf("unknown phase3 parser %q", tool)
	}
}

func phase3KnownAny(obj map[string]any, keys ...string) bool {
	for _, key := range keys {
		if _, ok := obj[key]; ok {
			return true
		}
	}
	return false
}

func phase3SliceLen(v any) int {
	if arr, ok := v.([]any); ok {
		return len(arr)
	}
	return 0
}

func phase3MarkTruncated(out *Phase3NormalizedOutput, obj map[string]any) {
	if phase3SliceLen(obj["actions"]) > maxPhase3Actions {
		out.Truncated = true
	}
	for _, key := range []string{"evidence", "output", "stdout", "stderr", "lines"} {
		if phase3SliceLen(obj[key]) > maxPhase3Evidence {
			out.Truncated = true
		}
	}
}

func phase3String(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func phase3Int(v any) (int64, bool) {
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

func setPhase3SummaryString(out *Phase3NormalizedOutput, key string, raw any, maxRunes int) {
	if raw == nil {
		return
	}
	switch v := raw.(type) {
	case string:
		s, changed := sanitizePhase3Text(v, maxRunes)
		if changed {
			out.Redacted = true
		}
		if s != "" {
			out.Summary[key] = s
		}
	case bool:
		out.Summary[key] = v
	case json.Number:
		out.Summary[key] = v
	case float64:
		out.Summary[key] = v
	case int64:
		out.Summary[key] = v
	case int:
		out.Summary[key] = v
	}
}

func setPhase3SummaryInt(out *Phase3NormalizedOutput, key string, raw any) {
	if n, ok := phase3Int(raw); ok {
		out.Summary[key] = n
	}
}

func phase3Actions(raw any, fallback []string) ([]string, bool) {
	out := make([]string, 0, maxPhase3Actions)
	changed := false
	if arr, ok := raw.([]any); ok {
		for _, item := range arr {
			s, ok := item.(string)
			if !ok {
				continue
			}
			clean, c := sanitizePhase3Text(s, 128)
			if c {
				changed = true
			}
			if clean == "" {
				continue
			}
			out = append(out, clean)
			if len(out) >= maxPhase3Actions {
				break
			}
		}
	}
	if len(out) == 0 {
		for _, s := range fallback {
			if s == "" {
				continue
			}
			clean, c := sanitizePhase3Text(s, 128)
			if c {
				changed = true
			}
			if clean != "" {
				out = append(out, clean)
			}
		}
	}
	if len(out) == 0 {
		out = []string{"run"}
	}
	return out, changed
}

func phase3EvidenceFrom(raw any) ([]string, bool) {
	lines := make([]string, 0, maxPhase3Evidence)
	changed := false
	appendLine := func(s string) {
		if len(lines) >= maxPhase3Evidence {
			changed = true
			return
		}
		clean, c := sanitizePhase3Text(s, maxPhase3EvidenceRunes)
		if c {
			changed = true
		}
		if clean != "" {
			lines = append(lines, clean)
		}
	}
	switch v := raw.(type) {
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok {
				appendLine(s)
			}
		}
	case string:
		for _, line := range strings.Split(v, "\n") {
			if strings.TrimSpace(line) != "" {
				appendLine(line)
			}
		}
	}
	return lines, changed
}

func phase3EvidenceFromObject(obj map[string]any, keys ...string) ([]string, bool) {
	for _, key := range keys {
		raw, ok := obj[key]
		if !ok {
			continue
		}
		lines, changed := phase3EvidenceFrom(raw)
		if len(lines) > 0 {
			return lines, changed
		}
	}
	return []string{}, false
}

func normalizeMetasploitOutput(obj map[string]any) (Phase3NormalizedOutput, error) {
	if !phase3KnownAny(obj, "tool", "module_id", "target", "status", "exit_code", "actions", "summary", "evidence", "output") {
		return Phase3NormalizedOutput{}, fmt.Errorf("malformed metasploit output")
	}
	out := newPhase3Output("metasploit-json")
	if n, ok := phase3Int(obj["exit_code"]); ok {
		out.Summary["exit_code"] = n
	}
	setPhase3SummaryString(&out, "module_id", obj["module_id"], 128)
	setPhase3SummaryString(&out, "target", obj["target"], 256)
	setPhase3SummaryString(&out, "status", obj["status"], 64)
	actionsRaw := obj["actions"]
	if summary, ok := obj["summary"].(map[string]any); ok {
		for _, key := range []string{"module_id", "target", "status", "exit_code", "options", "sessions"} {
			if v, ok := summary[key]; ok {
				if key == "exit_code" {
					setPhase3SummaryInt(&out, key, v)
				} else {
					setPhase3SummaryString(&out, key, v, maxPhase3SummaryRunes)
				}
			}
		}
	}
	fallbackAction := ""
	if mod := phase3String(obj["module_id"]); mod != "" {
		fallbackAction = "module_run"
	}
	actions, changed := phase3Actions(actionsRaw, []string{fallbackAction})
	out.Actions = actions
	if changed {
		out.Redacted = true
	}
	evidence, evChanged := phase3EvidenceFromObject(obj, "evidence", "output", "stdout", "stderr", "lines")
	out.Evidence = evidence
	if evChanged {
		out.Redacted = true
	}
	if b, ok := obj["redacted"].(bool); ok && b {
		out.Redacted = true
	}
	phase3MarkTruncated(&out, obj)
	return out, nil
}

func normalizeHashcatOutput(obj map[string]any) (Phase3NormalizedOutput, error) {
	if !phase3KnownAny(obj, "tool", "mode", "status", "exit_code", "recovered", "recovered_hashes", "total", "total_hashes", "cracked", "actions", "summary") {
		return Phase3NormalizedOutput{}, fmt.Errorf("malformed hashcat output")
	}
	out := newPhase3Output("hashcat-json")
	out.Actions = []string{"crack"}
	out.Redacted = true
	// Hashcat output is metadata-only: cracked plaintexts/hashes are never
	// included in the normalized output.
	if mode := obj["mode"]; mode != nil {
		switch m := mode.(type) {
		case string:
			clean, _ := sanitizePhase3Text(m, 64)
			if clean != "" {
				out.Summary["mode"] = clean
			}
		default:
			if n, ok := phase3Int(m); ok {
				out.Summary["mode"] = n
			}
		}
	}
	for _, key := range []string{"wordlist_id", "status", "session"} {
		setPhase3SummaryString(&out, key, obj[key], 128)
	}
	for _, key := range []string{"exit_code", "recovered", "recovered_hashes", "total", "total_hashes", "skipped", "progress_total"} {
		if v, ok := obj[key]; ok {
			setPhase3SummaryInt(&out, key, v)
		}
	}
	if summary, ok := obj["summary"].(map[string]any); ok {
		for _, key := range []string{"exit_code", "recovered", "recovered_hashes", "total", "total_hashes", "count", "cracked_count"} {
			if v, ok := summary[key]; ok {
				setPhase3SummaryInt(&out, key, v)
			}
		}
		for _, key := range []string{"mode", "status", "wordlist_id"} {
			if v, ok := summary[key]; ok {
				setPhase3SummaryString(&out, key, v, 128)
			}
		}
	}
	crackedCount := int64(0)
	if cracked, ok := obj["cracked"].([]any); ok {
		crackedCount = int64(len(cracked))
		out.Redacted = true
	}
	if crackedRows, ok := obj["rows"].([]any); ok && len(crackedRows) > 0 {
		crackedCount = int64(len(crackedRows))
		out.Redacted = true
	}
	if _, has := out.Summary["cracked_count"]; !has {
		if n, ok := phase3Int(obj["cracked_count"]); ok {
			crackedCount = n
		}
		out.Summary["cracked_count"] = crackedCount
	} else if crackedCount == 0 {
		if n, ok := out.Summary["cracked_count"].(int64); ok {
			crackedCount = n
		}
	}
	if _, ok := out.Summary["recovered"]; !ok {
		if _, ok := out.Summary["recovered_hashes"]; !ok && crackedCount > 0 {
			out.Summary["recovered"] = crackedCount
		}
	}
	out.Evidence = []string{"cracked entries redacted"}
	if crackedCount == 0 {
		out.Evidence = []string{"no cracked entries disclosed"}
	}
	if actions, changed := phase3Actions(obj["actions"], []string{"crack"}); changed || len(actions) > 0 {
		out.Actions = actions
		if changed {
			out.Redacted = true
		}
	}
	return out, nil
}

func normalizeAtomicOutput(obj map[string]any) (Phase3NormalizedOutput, error) {
	if !phase3KnownAny(obj, "tool", "technique_id", "target_profile", "exit_code", "status", "actions", "summary", "evidence", "output") {
		return Phase3NormalizedOutput{}, fmt.Errorf("malformed atomic output")
	}
	out := newPhase3Output("atomic-json")
	setPhase3SummaryString(&out, "technique_id", obj["technique_id"], 64)
	setPhase3SummaryString(&out, "target_profile", obj["target_profile"], 64)
	setPhase3SummaryString(&out, "test_guid", obj["test_guid"], 64)
	setPhase3SummaryString(&out, "status", obj["status"], 64)
	if v, ok := obj["exit_code"]; ok {
		setPhase3SummaryInt(&out, "exit_code", v)
	}
	if summary, ok := obj["summary"].(map[string]any); ok {
		for _, key := range []string{"technique_id", "target_profile", "test_guid", "status"} {
			setPhase3SummaryString(&out, key, summary[key], 128)
		}
		if v, ok := summary["exit_code"]; ok {
			setPhase3SummaryInt(&out, "exit_code", v)
		}
	}
	actions, changed := phase3Actions(obj["actions"], []string{"execute"})
	out.Actions = actions
	if changed {
		out.Redacted = true
	}
	evidence, evChanged := phase3EvidenceFromObject(obj, "evidence", "output", "stdout", "stderr", "lines")
	out.Evidence = evidence
	if evChanged {
		out.Redacted = true
	}
	if b, ok := obj["redacted"].(bool); ok && b {
		out.Redacted = true
	}
	phase3MarkTruncated(&out, obj)
	return out, nil
}

func normalizeRubeusOutput(obj map[string]any) (Phase3NormalizedOutput, error) {
	if !phase3KnownAny(obj, "tool", "action", "domain", "dc", "status", "exit_code", "actions", "summary", "evidence", "output", "tickets", "hashes") {
		return Phase3NormalizedOutput{}, fmt.Errorf("malformed rubeus output")
	}
	out := newPhase3Output("rubeus-json")
	setPhase3SummaryString(&out, "action", obj["action"], 64)
	setPhase3SummaryString(&out, "domain", obj["domain"], 253)
	setPhase3SummaryString(&out, "dc", obj["dc"], 253)
	setPhase3SummaryString(&out, "status", obj["status"], 64)
	if v, ok := obj["exit_code"]; ok {
		setPhase3SummaryInt(&out, "exit_code", v)
	}
	secretFields := 0
	for _, key := range []string{"ticket", "tickets", "hash", "hashes", "password", "credential", "credentials", "key", "session_key"} {
		if _, ok := obj[key]; ok {
			secretFields++
		}
	}
	if secretFields > 0 {
		out.Redacted = true
		out.Summary["redacted_items"] = int64(secretFields)
	}
	fallback := phase3String(obj["action"])
	if fallback == "" {
		fallback = "run"
	}
	actions, changed := phase3Actions(obj["actions"], []string{fallback})
	out.Actions = actions
	if changed {
		out.Redacted = true
	}
	evidence, evChanged := phase3EvidenceFromObject(obj, "evidence", "output", "stdout", "stderr", "lines")
	out.Evidence = evidence
	if evChanged {
		out.Redacted = true
	}
	if b, ok := obj["redacted"].(bool); ok && b {
		out.Redacted = true
	}
	phase3MarkTruncated(&out, obj)
	return out, nil
}

func normalizeMimikatzOutput(obj map[string]any) (Phase3NormalizedOutput, error) {
	if !phase3KnownAny(obj, "tool", "action", "status", "exit_code", "actions", "summary", "evidence", "output", "lines", "credentials", "hashes", "passwords", "tickets") {
		return Phase3NormalizedOutput{}, fmt.Errorf("malformed mimikatz output")
	}
	out := newPhase3Output("mimikatz-json")
	setPhase3SummaryString(&out, "action", obj["action"], 64)
	setPhase3SummaryString(&out, "status", obj["status"], 64)
	if v, ok := obj["exit_code"]; ok {
		setPhase3SummaryInt(&out, "exit_code", v)
	}
	secretFields := 0
	for _, key := range []string{"credentials", "hashes", "passwords", "tickets", "keys", "secrets", "password", "nthash"} {
		if _, ok := obj[key]; ok {
			secretFields++
		}
	}
	if secretFields > 0 {
		out.Redacted = true
		out.Summary["redacted_items"] = int64(secretFields)
	}
	fallback := phase3String(obj["action"])
	if fallback == "" {
		fallback = "run"
	}
	actions, changed := phase3Actions(obj["actions"], []string{fallback})
	out.Actions = actions
	if changed {
		out.Redacted = true
	}
	evidence, evChanged := phase3EvidenceFromObject(obj, "evidence", "output", "stdout", "stderr", "lines")
	out.Evidence = evidence
	if evChanged {
		out.Redacted = true
	}
	if b, ok := obj["redacted"].(bool); ok && b {
		out.Redacted = true
	}
	phase3MarkTruncated(&out, obj)
	return out, nil
}

func parsePhase3OutputFiles(parserName string, files []CollectedFile) (any, error) {
	allowedExt := map[string]bool{".json": true, ".jsonl": true, ".txt": true, ".log": true}
	candidates := make([]CollectedFile, 0, len(files))
	for _, f := range files {
		if !strings.HasPrefix(f.Path, "/work/out/") {
			continue
		}
		ext := strings.ToLower(pathExt(f.Path))
		if !allowedExt[ext] {
			continue
		}
		if len(f.Data) == 0 || len(f.Data) > phase3ParserMaxInputBytes {
			continue
		}
		candidates = append(candidates, f)
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("toolexec: no parseable phase3 collected files under /work/out")
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].Path < candidates[j].Path })
	for _, f := range candidates {
		encoded, ok := parsePhase3Stdout(parserName, f.Data, parsedOutputDefaultMaxBytes)
		if !ok {
			continue
		}
		var out Phase3NormalizedOutput
		if err := json.Unmarshal([]byte(encoded), &out); err != nil {
			continue
		}
		if out.Malformed {
			continue
		}
		return out, nil
	}
	return nil, fmt.Errorf("toolexec: no valid phase3 output found in collected files")
}

func pathExt(p string) string {
	idx := strings.LastIndexByte(p, '.')
	if idx < 0 {
		return ""
	}
	return p[idx:]
}
