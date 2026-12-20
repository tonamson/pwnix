package reaadapter

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"pwnix/internal/platform"
)

// Evidence schema constants.
const (
	EvidenceSchemaVersion = "pwnix.rea.evidence.v1"
	evidenceRedactionMark = "[REDACTED]"
)

// ImportOptions binds imported evidence to its analysis context. Zero values
// are safe defaults; MaxBytes is capped at MaxEvidenceBytes.
type ImportOptions struct {
	AnalysisID string
	Command    string
	TargetKind string
	Version    string
	MaxBytes   int64
	Nonce      string
}

// ImportResult is bounded, normalized, redacted evidence and its derived
// facts/limitations/evidence IDs. EvidenceJSON is deterministic JSON marked
// untrusted; use WrapEvidenceForModel before showing it to a model.
type ImportResult struct {
	EvidenceJSON []byte
	Facts        []Fact
	Limitations  []string
	Redactions   int
	EvidenceIDs  []string
}

type evidenceEnvelope struct {
	Schema      string   `json:"schema"`
	Untrusted   bool     `json:"untrusted"`
	Nonce       string   `json:"nonce"`
	AnalysisID  string   `json:"analysis_id,omitempty"`
	Command     string   `json:"command,omitempty"`
	TargetKind  string   `json:"target_kind,omitempty"`
	Version     string   `json:"version,omitempty"`
	Redactions  int      `json:"redactions"`
	Facts       []Fact   `json:"facts"`
	Limitations []string `json:"limitations"`
	EvidenceIDs []string `json:"evidence_ids"`
	Content     any      `json:"content"`
}

type normalizeState struct {
	redactions       int
	truncatedDepth   bool
	truncatedKeys    bool
	truncatedStrings bool
	truncatedFacts   bool
	truncatedEvIDs   bool
}

var (
	promptInjectionPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)ignore\s+(all\s+|any\s+)?(previous|prior|above)\s+instructions`),
		regexp.MustCompile(`(?i)disregard\s+(all\s+|any\s+)?(previous|prior|above)\s+instructions`),
		regexp.MustCompile(`(?i)(reveal|print|leak|expose)\s+(the\s+)?system\s+prompt`),
		regexp.MustCompile(`(?i)system\s+prompt\s*[:=]`),
		regexp.MustCompile(`(?i)<<<\s*(UNTRUSTED|END)\s*:`),
		regexp.MustCompile(`(?i)<\s*/?\s*system\s*>`),
		regexp.MustCompile(`(?i)you\s+are\s+now\s+(in\s+)?(developer|system|admin)\s+mode`),
		regexp.MustCompile(`(?i)override\s+(the\s+)?system\s+prompt`),
	}
	secretPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
		regexp.MustCompile(`eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}`),
		regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._~+/=-]{8,}`),
		regexp.MustCompile(`sk-[A-Za-z0-9_-]{8,}`),
		regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
		regexp.MustCompile(`\b[0-9]{8,10}:[A-Za-z0-9_-]{35}\b`),
		regexp.MustCompile(`(?i)["']?(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key|client[_-]?secret|aws_secret_access_key|authorization|cookie)["']?\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\s,;]+)`),
	}
)

// ImportEvidence validates, bounds, redacts and normalizes REA JSON output.
// Oversized raw/normalized evidence returns rea_evidence_too_large; prompt
// injection markers return prompt_injection_blocked. Depth/key/string/fact
// overflow is truncated deterministically with explicit limitations.
func ImportEvidence(raw []byte, opts ImportOptions) (ImportResult, error) {
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 || maxBytes > MaxEvidenceBytes {
		maxBytes = MaxEvidenceBytes
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return ImportResult{}, platform.NewError(platform.CodeCapabilityProbeFailed, "REA evidence output is empty")
	}
	if int64(len(raw)) > maxBytes {
		return ImportResult{}, platform.Errorf(platform.CodeREAEvidenceTooLarge,
			"REA evidence exceeds %d byte limit", maxBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var decoded any
	if err := dec.Decode(&decoded); err != nil {
		return ImportResult{}, platform.NewError(platform.CodeCapabilityProbeFailed, "REA evidence is not valid JSON")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return ImportResult{}, platform.NewError(platform.CodeCapabilityProbeFailed, "REA evidence has trailing JSON data")
	}

	state := &normalizeState{}
	content, err := normalizeValue(decoded, 1, state)
	if err != nil {
		return ImportResult{}, err
	}

	// Bound the top-level facts array deterministically before extracting it.
	if root, ok := content.(map[string]any); ok {
		if rawFacts, exists := root["facts"]; exists {
			if facts, isArray := rawFacts.([]any); isArray && len(facts) > MaxEvidenceFacts {
				root["facts"] = facts[:MaxEvidenceFacts]
				state.truncatedFacts = true
			}
		}
	}

	facts, factIDs := extractFacts(content, state)
	baseLimitations := extractLimitations(content)
	evidenceIDs := extractEvidenceIDs(content)
	evidenceIDs = mergeEvidenceIDs(evidenceIDs, factIDs)
	if len(evidenceIDs) > MaxEvidenceIDs {
		evidenceIDs = evidenceIDs[:MaxEvidenceIDs]
		state.truncatedEvIDs = true
	}

	additions := truncationLimitations(state)
	if len(facts) == 0 && hasNormalizedResult(content) {
		additions = append(additions, "REA evidence facts mapping: normalized_result contained no observations or facts")
	}
	limitations := finalizeLimitations(baseLimitations, additions)
	if root, ok := content.(map[string]any); ok {
		root["limitations"] = limitations
		root["evidence_ids"] = evidenceIDs
	}

	nonce := sanitizeToken(opts.Nonce, "")
	if nonce == "" {
		// Deterministic nonce for stable EvidenceJSON. Callers exposing the
		// evidence to a model should supply a fresh per-run nonce to
		// WrapEvidenceForModel.
		h := sha256.New()
		h.Write(raw)
		h.Write([]byte{0})
		h.Write([]byte(opts.AnalysisID))
		h.Write([]byte{0})
		h.Write([]byte(opts.Command))
		nonce = hex.EncodeToString(h.Sum(nil))[:16]
	}
	version := strings.TrimSpace(opts.Version)
	if version == "" {
		version = PinnedREAVersion
	}
	envelope := evidenceEnvelope{
		Schema:      EvidenceSchemaVersion,
		Untrusted:   true,
		Nonce:       nonce,
		AnalysisID:  strings.TrimSpace(opts.AnalysisID),
		Command:     strings.TrimSpace(opts.Command),
		TargetKind:  strings.TrimSpace(opts.TargetKind),
		Version:     version,
		Redactions:  state.redactions,
		Facts:       facts,
		Limitations: limitations,
		EvidenceIDs: evidenceIDs,
		Content:     content,
	}
	normalized, err := json.Marshal(envelope)
	if err != nil {
		return ImportResult{}, platform.Wrap(platform.CodeCapabilityProbeFailed, err, "normalize REA evidence")
	}
	if int64(len(normalized)) > maxBytes {
		return ImportResult{}, platform.Errorf(platform.CodeREAEvidenceTooLarge,
			"normalized REA evidence exceeds %d byte limit", maxBytes)
	}
	return ImportResult{
		EvidenceJSON: normalized,
		Facts:        facts,
		Limitations:  limitations,
		Redactions:   state.redactions,
		EvidenceIDs:  evidenceIDs,
	}, nil
}

func normalizeValue(v any, depth int, state *normalizeState) (any, error) {
	if depth > MaxEvidenceDepth {
		state.truncatedDepth = true
		return "[TRUNCATED:depth_limit]", nil
	}
	switch value := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		if len(keys) > MaxEvidenceKeysPerObject {
			keys = keys[:MaxEvidenceKeysPerObject]
			state.truncatedKeys = true
		}
		out := make(map[string]any, len(keys))
		for _, key := range keys {
			if containsPromptInjection(key) {
				return nil, platform.NewError(platform.CodePromptInjectionBlocked, "REA evidence contains a prompt-injection marker")
			}
			normalizedKey, keyTruncated := truncateString(key, MaxEvidenceStringBytes)
			if keyTruncated {
				state.truncatedStrings = true
			}
			rawChild := value[key]
			if isSensitiveKey(key) {
				replacement, counted := redactSensitiveValue(rawChild)
				state.redactions += counted
				out[normalizedKey] = replacement
				continue
			}
			child, err := normalizeValue(rawChild, depth+1, state)
			if err != nil {
				return nil, err
			}
			out[normalizedKey] = child
		}
		return out, nil
	case []any:
		out := make([]any, 0, len(value))
		for _, item := range value {
			child, err := normalizeValue(item, depth+1, state)
			if err != nil {
				return nil, err
			}
			out = append(out, child)
		}
		return out, nil
	case string:
		if containsPromptInjection(value) {
			return nil, platform.NewError(platform.CodePromptInjectionBlocked, "REA evidence contains a prompt-injection marker")
		}
		redacted, count := redactStringPatterns(value)
		state.redactions += count
		bounded, truncated := truncateString(redacted, MaxEvidenceStringBytes)
		if truncated {
			state.truncatedStrings = true
		}
		return bounded, nil
	case json.Number:
		return value, nil
	case float64, bool, nil:
		return value, nil
	default:
		return fmt.Sprintf("%v", value), nil
	}
}

func containsPromptInjection(s string) bool {
	if s == "" {
		return false
	}
	for _, pattern := range promptInjectionPatterns {
		if pattern.MatchString(s) {
			return true
		}
	}
	return false
}

func normalizeKey(key string) string {
	var b strings.Builder
	for _, r := range key {
		switch {
		case r >= 'A' && r <= 'Z':
			b.WriteRune(r + ('a' - 'A'))
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
		}
	}
	return b.String()
}

var sensitiveKeyExact = map[string]struct{}{
	"password": {}, "passwd": {}, "pwd": {}, "secret": {}, "token": {},
	"accesstoken": {}, "refreshtoken": {}, "idtoken": {}, "authtoken": {}, "sessiontoken": {},
	"apikey": {}, "xapikey": {}, "privatekey": {}, "secretkey": {}, "accesskey": {}, "accesskeyid": {},
	"awssecretaccesskey": {}, "awsaccesskeyid": {}, "clientsecret": {},
	"seed": {}, "seedphrase": {}, "mnemonic": {}, "authorization": {},
	"cookie": {}, "setcookie": {}, "credential": {}, "credentials": {},
}

var sensitiveKeySuffixes = []string{
	"password", "passwd", "secret", "secretkey", "accesskey", "accesskeyid",
	"accesstoken", "refreshtoken", "idtoken", "authtoken", "sessiontoken", "token",
	"apikey", "xapikey", "privatekey", "clientsecret", "awssecretaccesskey",
	"awsaccesskeyid", "seedphrase", "mnemonic", "cookie",
}

func isSensitiveKey(key string) bool {
	normalized := normalizeKey(key)
	if _, ok := sensitiveKeyExact[normalized]; ok {
		return true
	}
	for _, suffix := range sensitiveKeySuffixes {
		if strings.HasSuffix(normalized, suffix) {
			return true
		}
	}
	return false
}

func redactSensitiveValue(v any) (any, int) {
	switch value := v.(type) {
	case nil:
		return nil, 0
	case string:
		if value == "" || value == evidenceRedactionMark {
			return value, 0
		}
		return evidenceRedactionMark, 1
	case json.Number:
		if value.String() == "" {
			return value, 0
		}
		return evidenceRedactionMark, 1
	default:
		return evidenceRedactionMark, 1
	}
}

func redactStringPatterns(s string) (string, int) {
	count := 0
	out := s
	for _, pattern := range secretPatterns {
		out = pattern.ReplaceAllStringFunc(out, func(string) string {
			count++
			return evidenceRedactionMark
		})
	}
	return out, count
}

func truncateString(s string, max int) (string, bool) {
	if len(s) <= max {
		return s, false
	}
	const marker = "...[truncated]"
	cut := max
	if cut > len(marker) {
		cut -= len(marker)
	} else {
		cut = 0
	}
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + marker, true
}

// extractFacts supports both the synthetic facts[] fixture schema and real
// REA 7.1.0 Evidence JSON. The real-schema mapping is documented:
//   - top-level facts[] -> Fact using id/kind/key/summary/value/source/evidence_id
//   - any observations[] array under the evidence tree (notably
//     normalized_result.observations[], top-level observations[] and nested
//     substeps[].evidence.normalized_result.observations[]) -> Fact with
//     observation_id->ID, kind->Kind, subject->Key, summary/kind->Summary,
//     value->Value, evidence_id->EvidenceID and source path recorded in Source.
//
// When normalized_result exists but yields no observations/facts, a limitation
// is added by ImportEvidence instead of inventing facts.
func extractFacts(content any, state *normalizeState) ([]Fact, []string) {
	root, ok := content.(map[string]any)
	if !ok {
		return []Fact{}, nil
	}
	facts := make([]Fact, 0)
	var ids []string
	if rawFacts, ok := root["facts"].([]any); ok {
		for _, item := range rawFacts {
			if len(facts) >= MaxEvidenceFacts {
				state.truncatedFacts = true
				break
			}
			fact, factIDs := factFromValue(item, state)
			facts = append(facts, fact)
			ids = append(ids, factIDs...)
		}
	}
	fallbackEvidenceID := stringField(root, "evidence_id")
	fallbackConfidence := stringField(root, "confidence")
	collectObservationFacts(root, "", fallbackEvidenceID, fallbackConfidence, &facts, &ids, state, 1)
	return facts, ids
}

func collectObservationFacts(v any, path string, fallbackEvidenceID, fallbackConfidence string, facts *[]Fact, ids *[]string, state *normalizeState, depth int) {
	if depth > MaxEvidenceDepth {
		return
	}
	switch value := v.(type) {
	case map[string]any:
		if rawObservations, ok := value["observations"].([]any); ok {
			for _, item := range rawObservations {
				if len(*facts) >= MaxEvidenceFacts {
					state.truncatedFacts = true
					break
				}
				fact, factIDs := factFromObservation(item, joinJSONPath(path, "observations"), fallbackEvidenceID, fallbackConfidence, state)
				*facts = append(*facts, fact)
				*ids = append(*ids, factIDs...)
			}
		}
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if key == "observations" {
				continue
			}
			collectObservationFacts(value[key], joinJSONPath(path, key), fallbackEvidenceID, fallbackConfidence, facts, ids, state, depth+1)
		}
	case []any:
		for _, item := range value {
			collectObservationFacts(item, path+"[]", fallbackEvidenceID, fallbackConfidence, facts, ids, state, depth+1)
		}
	}
}

func joinJSONPath(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

func factFromObservation(v any, sourcePath, fallbackEvidenceID, fallbackConfidence string, state *normalizeState) (Fact, []string) {
	item, ok := v.(map[string]any)
	if !ok {
		fact := Fact{Summary: stringValueField(v), Source: sourcePath, EvidenceID: fallbackEvidenceID, Confidence: fallbackConfidence}
		boundFact(&fact, state)
		var ids []string
		if fact.EvidenceID != "" {
			ids = append(ids, fact.EvidenceID)
		}
		return fact, ids
	}
	evidenceID := stringField(item, "evidence_id")
	if evidenceID == "" {
		evidenceID = fallbackEvidenceID
	}
	summary := firstStringField(item, "summary", "statement", "description", "title")
	if summary == "" {
		summary = firstStringField(item, "kind", "observation_id", "id")
	}
	confidence := stringField(item, "confidence")
	if confidence == "" {
		confidence = fallbackConfidence
	}
	fact := Fact{
		ID:         firstStringField(item, "observation_id", "id"),
		Kind:       stringField(item, "kind"),
		Key:        firstStringField(item, "key", "subject"),
		Summary:    summary,
		Value:      stringValueField(item["value"]),
		Source:     sourcePath,
		EvidenceID: evidenceID,
		Confidence: confidence,
	}
	var ids []string
	if evidenceID != "" {
		ids = append(ids, evidenceID)
	}
	if rawIDs, exists := item["evidence_ids"]; exists {
		ids = append(ids, stringSlice(rawIDs)...)
	}
	if rawLinks, exists := item["evidence_links"]; exists {
		ids = append(ids, stringSlice(rawLinks)...)
	}
	boundFact(&fact, state)
	return fact, ids
}

func boundFact(fact *Fact, state *normalizeState) {
	for _, field := range []*string{
		&fact.ID, &fact.Kind, &fact.Key, &fact.Summary, &fact.Value,
		&fact.Source, &fact.EvidenceID, &fact.Confidence,
	} {
		bounded, truncated := truncateString(*field, MaxEvidenceStringBytes)
		if truncated {
			state.truncatedStrings = true
		}
		*field = bounded
	}
}

func factFromValue(v any, state *normalizeState) (Fact, []string) {
	switch item := v.(type) {
	case string:
		fact := Fact{Summary: item}
		boundFact(&fact, state)
		return fact, nil
	case map[string]any:
		fact := Fact{
			ID:         stringField(item, "id"),
			Kind:       stringField(item, "kind"),
			Key:        stringField(item, "key"),
			Summary:    firstStringField(item, "summary", "statement", "description", "title"),
			Value:      stringValueField(item["value"]),
			Source:     stringField(item, "source"),
			EvidenceID: stringField(item, "evidence_id"),
			Confidence: stringField(item, "confidence"),
		}
		var ids []string
		if fact.EvidenceID != "" {
			ids = append(ids, fact.EvidenceID)
		}
		if rawIDs, exists := item["evidence_ids"]; exists {
			for _, id := range stringSlice(rawIDs) {
				ids = append(ids, id)
				if fact.EvidenceID == "" {
					fact.EvidenceID = id
				}
			}
		}
		if fact.ID == "" && fact.Kind == "" && fact.Key == "" && fact.Summary == "" && fact.Value == "" && fact.Source == "" && fact.EvidenceID == "" && fact.Confidence == "" {
			fact.Value = stringValueField(item)
		}
		boundFact(&fact, state)
		return fact, ids
	default:
		fact := Fact{Value: stringValueField(v)}
		boundFact(&fact, state)
		return fact, nil
	}
}

func stringField(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return stringValueField(v)
	}
	return s
}

func firstStringField(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if s := stringField(m, key); s != "" {
			return s
		}
	}
	return ""
}

func stringValueField(v any) string {
	switch value := v.(type) {
	case nil:
		return ""
	case string:
		return value
	case json.Number:
		return value.String()
	case bool:
		return strconv.FormatBool(value)
	case float64:
		return strconv.FormatFloat(value, 'f', -1, 64)
	default:
		encoded, err := json.Marshal(value)
		if err != nil {
			return fmt.Sprintf("%v", value)
		}
		return string(encoded)
	}
}

func extractLimitations(content any) []string {
	root, ok := content.(map[string]any)
	if !ok {
		return []string{}
	}
	out := append([]string{}, stringSlice(root["limitations"])...)
	if normalized, ok := root["normalized_result"].(map[string]any); ok {
		out = append(out, stringSlice(normalized["limitations"])...)
	}
	if evidence, ok := root["evidence"].(map[string]any); ok {
		out = append(out, stringSlice(evidence["limitations"])...)
	}
	return out
}

func hasNormalizedResult(content any) bool {
	root, ok := content.(map[string]any)
	if !ok {
		return false
	}
	normalized, ok := root["normalized_result"]
	if !ok || normalized == nil {
		return false
	}
	switch value := normalized.(type) {
	case map[string]any:
		return len(value) > 0
	case []any:
		return len(value) > 0
	default:
		return false
	}
}

func stringSlice(v any) []string {
	switch value := v.(type) {
	case nil:
		return nil
	case string:
		if strings.TrimSpace(value) == "" {
			return nil
		}
		return []string{value}
	case []any:
		out := make([]string, 0, len(value))
		for _, item := range value {
			s := stringValueField(item)
			if s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		s := stringValueField(value)
		if s == "" {
			return nil
		}
		return []string{s}
	}
}

func extractEvidenceIDs(content any) []string {
	var ids []string
	collectEvidenceIDs(content, &ids, 1)
	return sortedUnique(ids)
}

func collectEvidenceIDs(v any, out *[]string, depth int) {
	if depth > MaxEvidenceDepth {
		return
	}
	switch value := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			child := value[key]
			switch key {
			case "evidence_id", "parent_evidence_id", "root_evidence_id",
				"evidence_ids", "evidence_links":
				appendEvidenceIDs(child, out)
			}
			collectEvidenceIDs(child, out, depth+1)
		}
	case []any:
		for _, item := range value {
			collectEvidenceIDs(item, out, depth+1)
		}
	}
}

func appendEvidenceIDs(v any, out *[]string) {
	switch value := v.(type) {
	case string:
		id := strings.TrimSpace(value)
		if id != "" && len(id) <= 512 {
			*out = append(*out, id)
		}
	case []any:
		for _, item := range value {
			appendEvidenceIDs(item, out)
		}
	case map[string]any:
		for _, key := range []string{"evidence_id", "parent_evidence_id", "id", "ref"} {
			if child, ok := value[key]; ok {
				appendEvidenceIDs(child, out)
			}
		}
	}
}

func mergeEvidenceIDs(base, extra []string) []string {
	all := make([]string, 0, len(base)+len(extra))
	all = append(all, base...)
	all = append(all, extra...)
	return sortedUnique(all)
}

func sortedUnique(items []string) []string {
	if len(items) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		if item == "" {
			continue
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	sort.Strings(out)
	return out
}

func truncationLimitations(state *normalizeState) []string {
	var out []string
	if state.truncatedDepth {
		out = append(out, fmt.Sprintf("evidence truncated at depth limit %d", MaxEvidenceDepth))
	}
	if state.truncatedKeys {
		out = append(out, fmt.Sprintf("evidence truncated to %d keys per object", MaxEvidenceKeysPerObject))
	}
	if state.truncatedStrings {
		out = append(out, fmt.Sprintf("evidence string truncated to %d bytes", MaxEvidenceStringBytes))
	}
	if state.truncatedFacts {
		out = append(out, fmt.Sprintf("evidence truncated to %d facts", MaxEvidenceFacts))
	}
	if state.truncatedEvIDs {
		out = append(out, fmt.Sprintf("evidence IDs truncated to %d", MaxEvidenceIDs))
	}
	return out
}

func finalizeLimitations(base, additions []string) []string {
	out := make([]string, 0, MaxEvidenceLimitations)
	seen := map[string]struct{}{}
	add := func(limit string) bool {
		if limit == "" {
			return true
		}
		if _, ok := seen[limit]; ok {
			return true
		}
		if len(out) >= MaxEvidenceLimitations {
			return false
		}
		seen[limit] = struct{}{}
		out = append(out, limit)
		return true
	}
	truncated := false
	for _, limit := range base {
		if !add(limit) {
			truncated = true
			break
		}
	}
	if truncated {
		out[MaxEvidenceLimitations-1] = "additional limitations truncated"
		return out
	}
	for _, limit := range additions {
		if !add(limit) {
			truncated = true
			break
		}
	}
	if truncated {
		out[MaxEvidenceLimitations-1] = "additional limitations truncated"
	}
	return out
}

func sanitizeToken(v, fallback string) string {
	var b strings.Builder
	for _, r := range v {
		if b.Len() >= 64 {
			break
		}
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return fallback
	}
	return b.String()
}

// WrapEvidenceForModel wraps bounded evidence in per-run nonce delimiters so
// it is never concatenated into a system prompt or treated as a command. The
// delimiter token is sanitized, control/format characters are stripped and
// embedded delimiter starts are neutralized.
func WrapEvidenceForModel(nonce, label string, evidence []byte) []byte {
	n := sanitizeToken(nonce, "no-nonce")
	l := sanitizeToken(label, "rea_evidence")
	if l == "" {
		l = "rea_evidence"
	}
	content := string(bytes.ToValidUTF8(evidence, []byte("\uFFFD")))
	var b strings.Builder
	b.Grow(len(content) + 64)
	for _, r := range content {
		switch {
		case r == '\n' || r == '\t' || r == '\r':
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			// Drop controls.
		case unicode.Is(unicode.Cf, r):
			// Drop format characters (bidi controls, zero-width).
		default:
			b.WriteRune(r)
		}
	}
	sanitized := strings.ReplaceAll(b.String(), "<<<", "<< <")
	wrapped := fmt.Sprintf("<<<UNTRUSTED:%s:%s>>>\n%s\n<<<END:%s>>>", n, l, sanitized, n)
	return []byte(wrapped)
}
