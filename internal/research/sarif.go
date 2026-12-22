package research

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"pwnix/internal/domain"
	"pwnix/internal/vault"
)

const (
	// MaxSARIFBytes is the hard cap for SARIF input and normalized artifacts.
	MaxSARIFBytes int64 = 16 << 20
	// MaxSARIFMessageBytes caps every normalized SARIF message string.
	MaxSARIFMessageBytes = 4096

	maxSARIFRuns               = 64
	maxSARIFResults            = 10000
	maxSARIFRules              = 20000
	maxSARIFLocationsPerResult = 32
	maxSARIFProperties         = 32
	maxSARIFPropertyKey        = 64
	maxSARIFPropertyValue      = 512
	maxSARIFFingerprints       = 16
	maxSARIFFingerprintKey     = 64
	maxSARIFFingerprintValue   = 256
	maxSARIFRuleIDLen          = 256
	maxSARIFRuleNameLen        = 256
	maxSARIFFileInfoRunes      = 1 << 20
)

// ErrSARIFRejected wraps every malformed, oversized, unsafe or out-of-bounds
// SARIF report. Reasons are stable codes; raw paths/messages are not echoed.
var ErrSARIFRejected = errors.New("research: invalid SARIF report")

// SARIFReport is the normalized SARIF 2.1.0 subset stored as evidence.
// Unknown standard SARIF fields are ignored on parse and not preserved.
type SARIFReport struct {
	Version string     `json:"version"`
	Runs    []SARIFRun `json:"runs"`
}

type SARIFRun struct {
	Tool    SARIFTool     `json:"tool"`
	Results []SARIFResult `json:"results"`
}

type SARIFTool struct {
	Driver SARIFDriver `json:"driver"`
}

type SARIFDriver struct {
	Name  string      `json:"name"`
	Rules []SARIFRule `json:"rules,omitempty"`
}

type SARIFRule struct {
	ID               string          `json:"id"`
	Name             string          `json:"name,omitempty"`
	ShortDescription SARIFMessage    `json:"shortDescription"`
	Properties       SARIFProperties `json:"properties,omitempty"`
	// Severity is the normalized critical|high|medium|low|info value. It is
	// serialized in Properties["severity"] to keep the artifact valid SARIF.
	Severity string `json:"-"`
}

type SARIFMessage struct {
	Text string `json:"text"`
}

type SARIFResult struct {
	RuleID              string            `json:"ruleId"`
	Message             SARIFMessage      `json:"message"`
	Level               string            `json:"level,omitempty"`
	Locations           []SARIFLocation   `json:"locations,omitempty"`
	Properties          SARIFProperties   `json:"properties,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	// Confidence is normalized from result/rule properties; serialized in
	// Properties["confidence"].
	Confidence string `json:"-"`
}

type SARIFLocation struct {
	PhysicalLocation SARIFPhysicalLocation `json:"physicalLocation"`
}

type SARIFPhysicalLocation struct {
	ArtifactLocation SARIFArtifactLocation `json:"artifactLocation"`
	Region           SARIFRegion           `json:"region"`
}

type SARIFArtifactLocation struct {
	URI string `json:"uri"`
}

type SARIFRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn,omitempty"`
}

// SARIFProperties is a bounded scalar-string property bag.
type SARIFProperties map[string]string

func (p *SARIFProperties) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("properties must be a JSON object")
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	out := SARIFProperties{}
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) > 128 {
		keys = keys[:128]
	}
	for _, k := range keys {
		v := raw[k]
		var s string
		if err := json.Unmarshal(v, &s); err == nil {
			out[k] = s
			continue
		}
		var f float64
		if err := json.Unmarshal(v, &f); err == nil {
			out[k] = strconv.FormatFloat(f, 'f', -1, 64)
			continue
		}
		var b bool
		if err := json.Unmarshal(v, &b); err == nil {
			out[k] = strconv.FormatBool(b)
			continue
		}
		// Ignore null/nested values in the bounded scalar bag.
	}
	*p = out
	return nil
}

// SARIFFileInfo holds indexed-file bounds used to validate SARIF locations.
type SARIFFileInfo struct {
	Path      string
	Lines     int
	LineRunes []int
}

// SARIFInfoFromContent builds file bounds from indexed source content.
func SARIFInfoFromContent(path, content string) SARIFFileInfo {
	lines := splitSourceLines(content)
	runeCounts := make([]int, len(lines))
	for i, line := range lines {
		runeCounts[i] = utf8.RuneCountInString(line)
	}
	return SARIFFileInfo{Path: path, Lines: len(lines), LineRunes: runeCounts}
}

var (
	sarifScriptStyleRE = regexp.MustCompile(`(?is)<(script|style)[^>]*>.*?</(script|style)>`)
	sarifTagRE         = regexp.MustCompile(`(?s)<[^>]*>`)
	sarifRuleIDRE      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,255}$`)
)

func sarifReject(reason string) error {
	return fmt.Errorf("%w: %s", ErrSARIFRejected, reason)
}

// --- raw decode structures -------------------------------------------------

type rawSARIFReport struct {
	Version string        `json:"version"`
	Runs    []rawSARIFRun `json:"runs"`
}

type rawSARIFRun struct {
	Tool    rawSARIFTool     `json:"tool"`
	Results []rawSARIFResult `json:"results"`
}

type rawSARIFTool struct {
	Driver rawSARIFDriver `json:"driver"`
}

type rawSARIFDriver struct {
	Name  string         `json:"name"`
	Rules []rawSARIFRule `json:"rules"`
}

type rawSARIFRule struct {
	ID                   string          `json:"id"`
	Name                 string          `json:"name"`
	ShortDescription     rawSARIFMessage `json:"shortDescription"`
	DefaultConfiguration struct {
		Level string `json:"level"`
	} `json:"defaultConfiguration"`
	Properties SARIFProperties `json:"properties"`
}

type rawSARIFMessage struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown"`
}

func (m *rawSARIFMessage) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		m.Text = s
		return nil
	}
	if len(trimmed) > 0 && trimmed[0] == 'n' {
		return nil
	}
	type alias rawSARIFMessage
	var a alias
	if err := json.Unmarshal(trimmed, &a); err != nil {
		return err
	}
	*m = rawSARIFMessage(a)
	return nil
}

type rawSARIFRuleRef struct {
	ID    string `json:"id"`
	Index *int   `json:"index"`
}

type rawSARIFResult struct {
	RuleID              string             `json:"ruleId"`
	RuleIndex           *int               `json:"ruleIndex"`
	Rule                *rawSARIFRuleRef   `json:"rule"`
	Message             rawSARIFMessage    `json:"message"`
	Level               string             `json:"level"`
	Locations           []rawSARIFLocation `json:"locations"`
	Properties          SARIFProperties    `json:"properties"`
	PartialFingerprints map[string]string  `json:"partialFingerprints"`
}

type rawSARIFLocation struct {
	PhysicalLocation *rawSARIFPhysicalLocation `json:"physicalLocation"`
	ArtifactLocation *rawSARIFArtifactLocation `json:"artifactLocation"`
	Region           *rawSARIFRegion           `json:"region"`
}

type rawSARIFPhysicalLocation struct {
	ArtifactLocation *rawSARIFArtifactLocation `json:"artifactLocation"`
	Region           *rawSARIFRegion           `json:"region"`
}

type rawSARIFArtifactLocation struct {
	URI string `json:"uri"`
}

type rawSARIFRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn"`
}

// ParseSARIF strictly parses and normalizes a bounded SARIF 2.1.0 report.
// Unknown SARIF fields are ignored. Inputs larger than maxBytes (hard-capped
// at 16 MiB) are rejected. Messages are stripped of HTML, redacted with the
// default secret redactor and truncated to 4 KiB. Fingerprints dedupe and sort
// results deterministically. Call ValidateSARIFReport with indexed file bounds
// to reject out-of-tree paths and out-of-range line/column values.
func ParseSARIF(data []byte, maxBytes int64) (SARIFReport, error) {
	limit := maxBytes
	if limit <= 0 || limit > MaxSARIFBytes {
		limit = MaxSARIFBytes
	}
	if len(data) == 0 {
		return SARIFReport{}, sarifReject("empty")
	}
	if int64(len(data)) > limit {
		return SARIFReport{}, sarifReject("too_large")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	var raw rawSARIFReport
	if err := dec.Decode(&raw); err != nil {
		return SARIFReport{}, sarifReject("malformed_json")
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return SARIFReport{}, sarifReject("trailing_data")
	}
	if strings.TrimSpace(raw.Version) != "2.1.0" {
		return SARIFReport{}, sarifReject("unsupported_version")
	}
	if len(raw.Runs) == 0 || len(raw.Runs) > maxSARIFRuns {
		return SARIFReport{}, sarifReject("invalid_runs")
	}

	redactor := vault.NewRedactor()
	report := SARIFReport{Version: "2.1.0", Runs: make([]SARIFRun, 0, len(raw.Runs))}
	totalResults := 0
	for _, rawRun := range raw.Runs {
		// Preserve raw rule order for ruleIndex resolution before dedupe.
		rawRuleIDs := make([]string, len(rawRun.Tool.Driver.Rules))
		rulesByID := map[string]SARIFRule{}
		ruleOrder := []string{}
		if len(rawRun.Tool.Driver.Rules) > maxSARIFRules {
			return SARIFReport{}, sarifReject("too_many_rules")
		}
		for i, rr := range rawRun.Tool.Driver.Rules {
			id := sanitizeSARIFToken(rr.ID, maxSARIFRuleIDLen, redactor)
			rawRuleIDs[i] = id
			if id == "" {
				continue
			}
			severity := normalizeSARIFSeverity(rr.Properties["severity"], rr.Properties["security-severity"], rr.DefaultConfiguration.Level)
			props := normalizeSARIFProperties(rr.Properties, redactor)
			props["severity"] = severity
			if _, ok := rulesByID[id]; !ok {
				ruleOrder = append(ruleOrder, id)
			}
			rulesByID[id] = SARIFRule{
				ID:               id,
				Name:             sanitizeSARIFToken(rr.Name, maxSARIFRuleNameLen, redactor),
				ShortDescription: SARIFMessage{Text: sanitizeSARIFMessage(firstNonEmpty(rr.ShortDescription.Text, rr.ShortDescription.Markdown), redactor)},
				Properties:       props,
				Severity:         severity,
			}
		}

		if len(rawRun.Results) > maxSARIFResults {
			return SARIFReport{}, sarifReject("too_many_results")
		}
		normalizedResults := make([]SARIFResult, 0, len(rawRun.Results))
		for _, rr := range rawRun.Results {
			totalResults++
			if totalResults > maxSARIFResults {
				return SARIFReport{}, sarifReject("too_many_results")
			}
			ruleID := resolveRawRuleID(rr, rawRuleIDs)
			if ruleID == "" {
				return SARIFReport{}, sarifReject("missing_rule_id")
			}
			ruleID = sanitizeSARIFToken(ruleID, maxSARIFRuleIDLen, redactor)
			if ruleID == "" || !sarifRuleIDRE.MatchString(ruleID) {
				return SARIFReport{}, sarifReject("invalid_rule_id")
			}
			rule, ok := rulesByID[ruleID]
			if !ok {
				level := strings.ToLower(strings.TrimSpace(rr.Level))
				severity := severityFromSARIFLevel(level)
				props := normalizeSARIFProperties(rr.Properties, redactor)
				props["severity"] = severity
				rule = SARIFRule{
					ID:         ruleID,
					Properties: props,
					Severity:   severity,
				}
				rulesByID[ruleID] = rule
				ruleOrder = append(ruleOrder, ruleID)
			}
			levelRaw := strings.ToLower(strings.TrimSpace(rr.Level))
			if levelRaw == "" {
				levelRaw = strings.ToLower(strings.TrimSpace(rule.Properties["default_level"]))
			}
			level, err := normalizeSARIFLevel(levelRaw, rule.Severity)
			if err != nil {
				return SARIFReport{}, err
			}
			if len(rr.Locations) == 0 || len(rr.Locations) > maxSARIFLocationsPerResult {
				return SARIFReport{}, sarifReject("invalid_locations")
			}
			locations := make([]SARIFLocation, 0, len(rr.Locations))
			for _, rl := range rr.Locations {
				loc, err := normalizeSARIFLocation(rl)
				if err != nil {
					return SARIFReport{}, err
				}
				locations = append(locations, loc)
			}
			msgRaw := firstNonEmpty(rr.Message.Text, rr.Message.Markdown)
			msg := sanitizeSARIFMessage(msgRaw, redactor)
			if msg == "" {
				msg = "Static analysis finding"
			}
			props := normalizeSARIFProperties(rr.Properties, redactor)
			confidence := normalizeSARIFConfidence(firstNonEmpty(rr.Properties["confidence"], rule.Properties["confidence"]))
			props["confidence"] = confidence
			fps := normalizeSARIFFingerprints(rr.PartialFingerprints, redactor)
			normalizedResults = append(normalizedResults, SARIFResult{
				RuleID:              ruleID,
				Message:             SARIFMessage{Text: msg},
				Level:               level,
				Locations:           locations,
				Properties:          props,
				PartialFingerprints: fps,
				Confidence:          confidence,
			})
		}
		normalizedResults = dedupeAndSortSARIFResults(normalizedResults)
		rules := make([]SARIFRule, 0, len(rulesByID))
		for _, id := range ruleOrder {
			if rule, ok := rulesByID[id]; ok {
				rules = append(rules, rule)
			}
		}
		sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
		driverName := sanitizeSARIFToken(rawRun.Tool.Driver.Name, 256, redactor)
		if driverName == "" {
			driverName = "unknown"
		}
		report.Runs = append(report.Runs, SARIFRun{
			Tool:    SARIFTool{Driver: SARIFDriver{Name: driverName, Rules: rules}},
			Results: normalizedResults,
		})
	}
	return report, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func resolveRawRuleID(rr rawSARIFResult, rawRuleIDs []string) string {
	if strings.TrimSpace(rr.RuleID) != "" {
		return strings.TrimSpace(rr.RuleID)
	}
	if rr.Rule != nil {
		if strings.TrimSpace(rr.Rule.ID) != "" {
			return strings.TrimSpace(rr.Rule.ID)
		}
		if rr.Rule.Index != nil {
			idx := *rr.Rule.Index
			if idx >= 0 && idx < len(rawRuleIDs) && rawRuleIDs[idx] != "" {
				return rawRuleIDs[idx]
			}
		}
	}
	if rr.RuleIndex != nil {
		idx := *rr.RuleIndex
		if idx >= 0 && idx < len(rawRuleIDs) && rawRuleIDs[idx] != "" {
			return rawRuleIDs[idx]
		}
	}
	return ""
}

func normalizeSARIFLocation(raw rawSARIFLocation) (SARIFLocation, error) {
	var artifact *rawSARIFArtifactLocation
	var region *rawSARIFRegion
	if raw.PhysicalLocation != nil {
		artifact = raw.PhysicalLocation.ArtifactLocation
		region = raw.PhysicalLocation.Region
	}
	if artifact == nil {
		artifact = raw.ArtifactLocation
	}
	if region == nil {
		region = raw.Region
	}
	if artifact == nil || region == nil {
		return SARIFLocation{}, sarifReject("missing_location")
	}
	path, err := normalizeSARIFPath(artifact.URI)
	if err != nil {
		return SARIFLocation{}, err
	}
	if region.StartLine <= 0 || region.StartColumn < 0 {
		return SARIFLocation{}, sarifReject("invalid_region")
	}
	col := region.StartColumn
	if col == 0 {
		col = 1
	}
	return SARIFLocation{PhysicalLocation: SARIFPhysicalLocation{
		ArtifactLocation: SARIFArtifactLocation{URI: path},
		Region:           SARIFRegion{StartLine: region.StartLine, StartColumn: col},
	}}, nil
}

func normalizeSARIFPath(raw string) (string, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return "", sarifReject("invalid_path")
	}
	if len(raw) > DefaultMaxPathLen || strings.Contains(raw, "\\") || strings.Contains(raw, "%") ||
		strings.Contains(raw, "://") || strings.HasPrefix(raw, "file:") || strings.HasPrefix(raw, "/") {
		return "", sarifReject("path_out_of_tree")
	}
	for _, r := range raw {
		if r == 0 || r == 0x7f || r < 0x20 {
			return "", sarifReject("invalid_path")
		}
	}
	for strings.HasPrefix(raw, "./") {
		raw = raw[2:]
	}
	if raw == "" {
		return "", sarifReject("invalid_path")
	}
	if err := domain.ValidateSourcePath(raw); err != nil {
		return "", sarifReject("path_out_of_tree")
	}
	return raw, nil
}

func normalizeSARIFLevel(raw, ruleSeverity string) (string, error) {
	switch raw {
	case "", "error", "warning", "note", "none":
	default:
		return "", sarifReject("invalid_level")
	}
	switch raw {
	case "error", "warning", "note", "none":
		return raw, nil
	}
	switch ruleSeverity {
	case "critical", "high":
		return "error", nil
	case "medium":
		return "warning", nil
	default:
		return "note", nil
	}
}

func normalizeSARIFSeverity(rawProperty, securitySeverity, level string) string {
	switch strings.ToLower(strings.TrimSpace(rawProperty)) {
	case "critical", "high", "medium", "low", "info":
		return strings.ToLower(strings.TrimSpace(rawProperty))
	}
	if sec, err := strconv.ParseFloat(strings.TrimSpace(securitySeverity), 64); err == nil && sec > 0 {
		switch {
		case sec >= 9:
			return "critical"
		case sec >= 7:
			return "high"
		case sec >= 4:
			return "medium"
		default:
			return "low"
		}
	}
	return severityFromSARIFLevel(strings.ToLower(strings.TrimSpace(level)))
}

func severityFromSARIFLevel(level string) string {
	switch level {
	case "error":
		return "high"
	case "warning":
		return "medium"
	case "note", "none":
		return "low"
	default:
		return "medium"
	}
}

func normalizeSARIFConfidence(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "high", "medium", "low", "heuristic":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "medium"
	}
}

func isSARIFPropertyKeyRune(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.'
}

func normalizeSARIFProperties(raw SARIFProperties, redactor *vault.Redactor) SARIFProperties {
	out := SARIFProperties{}
	if len(raw) == 0 {
		return out
	}
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if len(out) >= maxSARIFProperties {
			break
		}
		if k == "" || len(k) > maxSARIFPropertyKey {
			continue
		}
		valid := true
		for _, r := range k {
			if !isSARIFPropertyKeyRune(r) {
				valid = false
				break
			}
		}
		if !valid {
			continue
		}
		value := sanitizeSARIFPlainText(raw[k], redactor, maxSARIFPropertyValue)
		out[k] = value
	}
	return out
}

func normalizeSARIFFingerprints(raw map[string]string, redactor *vault.Redactor) map[string]string {
	if len(raw) == 0 {
		return nil
	}
	out := map[string]string{}
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if len(out) >= maxSARIFFingerprints {
			break
		}
		key := sanitizeSARIFToken(k, maxSARIFFingerprintKey, redactor)
		if key == "" {
			continue
		}
		value := sanitizeSARIFPlainText(raw[k], redactor, maxSARIFFingerprintValue)
		if value == "" {
			continue
		}
		out[key] = value
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func sanitizeSARIFToken(raw string, maxBytes int, redactor *vault.Redactor) string {
	if redactor == nil {
		redactor = vault.NewRedactor()
	}
	s := strings.TrimSpace(strings.ToValidUTF8(raw, " "))
	// Tokens (rule IDs/driver names) must not contain HTML/control/whitespace.
	var b strings.Builder
	for _, r := range s {
		if r == 0 || r == 0x7f || r < 0x20 || r == '<' || r == '>' {
			continue
		}
		b.WriteRune(r)
	}
	out := redactor.RedactString(b.String())
	out = strings.TrimSpace(out)
	if maxBytes > 0 {
		out = truncateUTF8Bytes(out, maxBytes)
	}
	return out
}

func sanitizeSARIFPlainText(raw string, redactor *vault.Redactor, maxBytes int) string {
	if redactor == nil {
		redactor = vault.NewRedactor()
	}
	s := strings.ToValidUTF8(raw, " ")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteRune(r)
			continue
		}
		if r == 0 || r == 0x7f || r < 0x20 || (r >= 0x80 && r <= 0x9f) {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	clean := b.String()
	clean = sarifScriptStyleRE.ReplaceAllString(clean, " ")
	clean = sarifTagRE.ReplaceAllString(clean, " ")
	clean = strings.NewReplacer("<", "‹", ">", "›").Replace(clean)
	clean = redactor.RedactString(clean)
	clean = strings.TrimSpace(clean)
	if maxBytes <= 0 {
		maxBytes = MaxSARIFMessageBytes
	}
	if len(clean) > maxBytes {
		clean = strings.TrimSpace(truncateUTF8Bytes(clean, maxBytes))
	}
	return clean
}

func sanitizeSARIFMessage(raw string, redactor *vault.Redactor) string {
	return sanitizeSARIFPlainText(raw, redactor, MaxSARIFMessageBytes)
}

func sarifResultKey(r SARIFResult) string {
	if len(r.PartialFingerprints) > 0 {
		keys := make([]string, 0, len(r.PartialFingerprints))
		for k := range r.PartialFingerprints {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var b strings.Builder
		for _, k := range keys {
			b.WriteString(k)
			b.WriteByte('=')
			b.WriteString(r.PartialFingerprints[k])
			b.WriteByte(';')
		}
		return "fp:" + b.String()
	}
	path, line, col := "", 0, 0
	if len(r.Locations) > 0 {
		loc := r.Locations[0].PhysicalLocation
		path = loc.ArtifactLocation.URI
		line = loc.Region.StartLine
		col = loc.Region.StartColumn
	}
	return "computed:" + sha256String(r.RuleID+"|"+path+"|"+strconv.Itoa(line)+"|"+strconv.Itoa(col)+"|"+r.Message.Text)
}

func dedupeAndSortSARIFResults(results []SARIFResult) []SARIFResult {
	if len(results) == 0 {
		return []SARIFResult{}
	}
	type keyed struct {
		r   SARIFResult
		key string
	}
	items := make([]keyed, len(results))
	for i, r := range results {
		items[i] = keyed{r: r, key: sarifResultKey(r)}
	}
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		apath, aline, acol := "", 0, 0
		if len(a.r.Locations) > 0 {
			loc := a.r.Locations[0].PhysicalLocation
			apath, aline, acol = loc.ArtifactLocation.URI, loc.Region.StartLine, loc.Region.StartColumn
		}
		bpath, bline, bcol := "", 0, 0
		if len(b.r.Locations) > 0 {
			loc := b.r.Locations[0].PhysicalLocation
			bpath, bline, bcol = loc.ArtifactLocation.URI, loc.Region.StartLine, loc.Region.StartColumn
		}
		if apath != bpath {
			return apath < bpath
		}
		if aline != bline {
			return aline < bline
		}
		if acol != bcol {
			return acol < bcol
		}
		if a.r.RuleID != b.r.RuleID {
			return a.r.RuleID < b.r.RuleID
		}
		if a.key != b.key {
			return a.key < b.key
		}
		return a.r.Message.Text < b.r.Message.Text
	})
	out := make([]SARIFResult, 0, len(items))
	seen := map[string]bool{}
	for _, item := range items {
		if seen[item.key] {
			continue
		}
		seen[item.key] = true
		out = append(out, item.r)
	}
	return out
}

// ValidateSARIFReport verifies that every result location references a file
// in the indexed source snapshot and that line/column values are within
// bounds. It fails closed with ErrSARIFRejected and never echoes raw paths.
func ValidateSARIFReport(report SARIFReport, files map[string]SARIFFileInfo) error {
	if strings.TrimSpace(report.Version) != "2.1.0" {
		return sarifReject("unsupported_version")
	}
	if len(report.Runs) == 0 || len(report.Runs) > maxSARIFRuns {
		return sarifReject("invalid_runs")
	}
	for _, run := range report.Runs {
		for _, result := range run.Results {
			if len(result.Locations) == 0 {
				return sarifReject("missing_location")
			}
			for _, loc := range result.Locations {
				phys := loc.PhysicalLocation
				path := phys.ArtifactLocation.URI
				if _, err := normalizeSARIFPath(path); err != nil {
					return sarifReject("path_out_of_tree")
				}
				info, ok := files[path]
				if !ok {
					return sarifReject("path_out_of_tree")
				}
				line := phys.Region.StartLine
				if info.Lines <= 0 || line < 1 || line > info.Lines {
					return sarifReject("line_out_of_bounds")
				}
				col := phys.Region.StartColumn
				if col < 1 {
					col = 1
				}
				maxCol := 1
				if line-1 < len(info.LineRunes) {
					maxCol = info.LineRunes[line-1] + 1
				}
				if col > maxCol {
					return sarifReject("column_out_of_bounds")
				}
			}
		}
	}
	return nil
}
