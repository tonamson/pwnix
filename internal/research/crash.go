package research

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// V2 U5 Task 8: crash dedupe, triage and crash->finding conversion.
//
// Crash inputs and stacks are untrusted data: they are bounded, sanitized and
// redacted before persistence, and crash inputs are never executed here. Stack
// hashes normalize addresses/registers/paths/timestamps so equivalent crashes
// dedupe deterministically.

const (
	// MaxCrashInputBytes bounds one crash input (1 MiB).
	MaxCrashInputBytes = 1 << 20
	// MaxCrashSummaryBytes bounds the redacted stack/triage summary (4 KiB).
	MaxCrashSummaryBytes = 4 << 10
	// MaxCrashFrames bounds the frames kept in triage JSON.
	MaxCrashFrames = 8
	// MaxCrashFrameRunes bounds one normalized frame string.
	MaxCrashFrameRunes = 256
	// MaxCrashReasonRunes bounds a triage/minimization reason label.
	MaxCrashReasonRunes = 120
	// MaxCrashAdvisoryRootCauseBytes bounds advisory root_cause text.
	MaxCrashAdvisoryRootCauseBytes = 4 << 10
	// MaxCrashAdvisoryReasoningBytes bounds advisory reasoning text.
	MaxCrashAdvisoryReasoningBytes = 8 << 10
	// MaxCrashAdvisoryJSONBytes bounds strict advisory JSON input.
	MaxCrashAdvisoryJSONBytes = 16 << 10
	// MaxCrashTriageJSONBytes bounds stored triage_json.
	MaxCrashTriageJSONBytes = 64 << 10

	crashTimeLayout = "2006-01-02T15:04:05.000000000Z"
)

// Canonical crash fault classes.
const (
	CrashFaultHeapBufferOverflow  = "heap-buffer-overflow"
	CrashFaultStackBufferOverflow = "stack-buffer-overflow"
	CrashFaultStackOverflow       = "stack-overflow"
	CrashFaultUseAfterFree        = "use-after-free"
	CrashFaultNullDeref           = "null-deref"
	CrashFaultAssertion           = "assertion"
	CrashFaultTimeout             = "timeout"
	CrashFaultOOM                 = "oom"
	CrashFaultCrash               = "crash"
)

var (
	crashHexRE        = regexp.MustCompile(`0x[0-9a-fA-F]+`)
	crashPIDRE        = regexp.MustCompile(`==\d+==`)
	crashTimestampRE  = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b|\[\d{1,2}:\d{2}:\d{2}(?:\.\d+)?\]`)
	crashRegisterRE   = regexp.MustCompile(`(?i)\b(?:rax|rbx|rcx|rdx|rsi|rdi|rbp|rsp|rip|r8|r9|r10|r11|r12|r13|r14|r15|eax|ebx|ecx|edx|esi|edi|ebp|esp|eip)\b\s*[:=]\s*(?:0x)?[0-9a-fA-F]+`)
	crashThreadRE     = regexp.MustCompile(`(?i)\b(?:pid|tid|thread|goroutine)\s*[=:]?\s*\d+\b`)
	crashSanitizerRE  = regexp.MustCompile(`(?i)\b(AddressSanitizer|UndefinedBehaviorSanitizer|ThreadSanitizer|MemorySanitizer|LeakSanitizer|HWAddressSanitizer)\s*:\s*([A-Za-z0-9_-]+)`)
	crashPythonFileRE = regexp.MustCompile(`^\s*File "([^"]+)", line (\d+)(?:, in ([A-Za-z0-9_<>]+))?`)
	crashGoFuncLineRE = regexp.MustCompile(`^[A-Za-z0-9_./*()\[\]<>-]+\(.*\)$`)
	crashOOMWordRE    = regexp.MustCompile(`(?i)\boom\b`)
)

// CrashService ingests, dedupes, triages and minimizes crashes and converts
// them into candidate canonical findings. It implements CrashIngestor.
type CrashService struct {
	Store        *store.Store
	Artifacts    *artifacts.Store
	Redactor     *vault.Redactor
	Runner       SandboxRunner
	Availability *ToolAvailability
	Caps         *Caps
	Now          func() time.Time

	// Oracle is an optional injected MinimizerOracle (tests/adapters). When
	// nil, Minimize builds the production sandbox harness oracle.
	Oracle MinimizerOracle
	// Getenv optionally overrides environment lookups for pinned image refs.
	Getenv func(string) string
}

var _ CrashIngestor = (*CrashService)(nil)

// TriageOptions controls rule-based triage and optional agent advisory data.
type TriageOptions struct {
	Advisory TriageAdvisory `json:"advisory"`
	// Status defaults to triaged; duplicate and rejected are also accepted.
	Status string `json:"status,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// TriageAdvisory is optional model-supplied root-cause advice. It is always
// validated strictly and stored with source "agent_advisory" so it is never
// confused with deterministic runner/rule output.
type TriageAdvisory struct {
	RootCause  string  `json:"root_cause"`
	FaultClass string  `json:"fault_class"`
	Confidence float64 `json:"confidence"`
	Reasoning  string  `json:"reasoning"`
	// RawJSON, when set, is strictly decoded (no unknown fields/trailing data)
	// and replaces the structured fields.
	RawJSON string `json:"-"`
}

type triageAdvisoryWire struct {
	RootCause  string  `json:"root_cause"`
	FaultClass string  `json:"fault_class"`
	Confidence float64 `json:"confidence"`
	Reasoning  string  `json:"reasoning"`
}

// ParseTriageAdvisoryJSON strictly decodes an advisory JSON document with
// exactly {root_cause, fault_class, confidence, reasoning}.
func ParseTriageAdvisoryJSON(data []byte) (TriageAdvisory, error) {
	if len(data) > MaxCrashAdvisoryJSONBytes {
		return TriageAdvisory{}, errors.New("advisory JSON exceeds size bound")
	}
	var wire triageAdvisoryWire
	if err := decodeStrictJSONBytes(data, &wire, '{'); err != nil {
		return TriageAdvisory{}, err
	}
	return TriageAdvisory{
		RootCause: wire.RootCause, FaultClass: wire.FaultClass,
		Confidence: wire.Confidence, Reasoning: wire.Reasoning,
	}, nil
}

// UnmarshalJSON enforces strict advisory JSON decoding.
func (a *TriageAdvisory) UnmarshalJSON(data []byte) error {
	parsed, err := ParseTriageAdvisoryJSON(data)
	if err != nil {
		return err
	}
	*a = parsed
	return nil
}

// FindingDraft is the operator/agent draft converted from a crash into a
// canonical candidate finding. All text is sanitized/redacted before storage.
type FindingDraft struct {
	Title              string          `json:"title"`
	Severity           domain.Severity `json:"severity"`
	VulnClass          string          `json:"vuln_class"`
	Summary            string          `json:"summary"`
	Impact             string          `json:"impact"`
	Remediation        string          `json:"remediation"`
	Confidence         float64         `json:"confidence"`
	CWEIDs             []string        `json:"cwe_ids,omitempty"`
	CVEIDs             []string        `json:"cve_ids,omitempty"`
	AttackTechniqueIDs []string        `json:"attack_technique_ids,omitempty"`
	AffectedAssetIDs   []string        `json:"affected_asset_ids,omitempty"`
	RunID              string          `json:"run_id,omitempty"`
	NodeID             string          `json:"node_id,omitempty"`
	ProvenanceAgent    string          `json:"provenance_agent,omitempty"`
	ProvenanceNode     string          `json:"provenance_node,omitempty"`
	MetadataJSON       string          `json:"metadata_json,omitempty"`
}

// ConvertRequest wraps the finding draft for ConvertToFinding.
type ConvertRequest struct {
	FindingDraft FindingDraft `json:"finding_draft"`
}

type crashTriageAdvisory struct {
	RootCause  string  `json:"root_cause"`
	FaultClass string  `json:"fault_class"`
	Confidence float64 `json:"confidence"`
	Reasoning  string  `json:"reasoning"`
	Source     string  `json:"source"`
}

type crashTriageRecord struct {
	FaultType     string               `json:"fault_type,omitempty"`
	FaultClass    string               `json:"fault_class,omitempty"`
	Summary       string               `json:"summary,omitempty"`
	Frames        []string             `json:"frames"`
	Source        string               `json:"source,omitempty"`
	Advisory      *crashTriageAdvisory `json:"advisory,omitempty"`
	Reason        string               `json:"reason,omitempty"`
	Minimizer     string               `json:"minimizer,omitempty"`
	OriginalSize  int                  `json:"original_size,omitempty"`
	MinimizedSize int                  `json:"minimized_size,omitempty"`
	Reproduced    *bool                `json:"reproduced,omitempty"`
	StackHash     string               `json:"stack_hash,omitempty"`
}

type fuzzCrashEventPayload struct {
	CrashID      string `json:"crash_id"`
	CampaignID   string `json:"campaign_id"`
	EngagementID string `json:"engagement_id"`
	StackHash    string `json:"stack_hash"`
	Status       string `json:"status"`
}

type crashTriageEventPayload struct {
	CrashID      string `json:"crash_id"`
	CampaignID   string `json:"campaign_id"`
	EngagementID string `json:"engagement_id"`
	StackHash    string `json:"stack_hash"`
	Status       string `json:"status"`
}

type findingCandidateEventPayload struct {
	FindingID    string `json:"finding_id"`
	CrashID      string `json:"crash_id"`
	CampaignID   string `json:"campaign_id"`
	EngagementID string `json:"engagement_id"`
}

func (s *CrashService) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *CrashService) redactor() *vault.Redactor {
	if s != nil && s.Redactor != nil {
		return s.Redactor
	}
	return vault.NewRedactor()
}

// StackHash hashes a normalized raw stack (sanitizer signature + top 8
// frames) deterministically. Empty stacks fall back to the normalized fault
// type plus the first normalized line, or the literal "faultType\nunknown"
// when both are absent.
func StackHash(rawStack string) string {
	return stackHash(rawStack, "")
}

// StackHashForFault is StackHash with an explicit fault type token.
func StackHashForFault(rawStack, faultType string) string {
	return stackHash(rawStack, faultType)
}

// StackHash is the CrashService method form for callers holding the service.
func (s *CrashService) StackHash(rawStack string) string {
	return StackHash(rawStack)
}

func stackHash(rawStack, faultType string) string {
	raw := truncateUTF8Bytes(rawStack, MaxCrashStackBytes)
	info := normalizeCrashStack(raw, faultType)
	if info.Signature == "" && len(info.Frames) == 0 {
		ft := normalizeFaultType(faultType)
		if ft == "" {
			ft = "faultType"
		}
		line := firstNonEmptyNormalizedCrashLine(raw)
		if line == "" {
			line = "unknown"
		}
		return sha256String(ft + "\n" + line)
	}
	ft := normalizeFaultType(faultType)
	if ft == "" {
		ft = normalizeFaultType(info.FaultClass)
	}
	if ft == "" {
		ft = "unknown"
	}
	var b strings.Builder
	b.WriteString("fault=")
	b.WriteString(ft)
	b.WriteByte('\n')
	if info.Signature != "" {
		b.WriteString("signature=")
		b.WriteString(info.Signature)
		b.WriteByte('\n')
	}
	for i, frame := range info.Frames {
		if i >= MaxCrashFrames {
			break
		}
		b.WriteString("frame=")
		b.WriteString(frame)
		b.WriteByte('\n')
	}
	return sha256String(b.String())
}

type crashStackInfo struct {
	FaultClass string
	Signature  string
	Frames     []string
}

func normalizeCrashStack(rawStack, faultType string) crashStackInfo {
	var info crashStackInfo
	raw := strings.ReplaceAll(rawStack, "\r\n", "\n")
	raw = strings.ReplaceAll(raw, "\r", "\n")
	lines := strings.Split(raw, "\n")
	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" {
			continue
		}
		if info.Signature == "" {
			if m := crashSanitizerRE.FindStringSubmatch(trimmed); m != nil {
				info.Signature = canonicalSanitizerName(m[1]) + ": " + strings.ToLower(m[2])
			} else if lower := strings.ToLower(trimmed); strings.Contains(lower, "runtime error:") {
				idx := strings.Index(lower, "runtime error:")
				info.Signature = normalizeCrashLine(trimmed[idx:])
			} else if strings.HasPrefix(lower, "panic:") {
				info.Signature = normalizeCrashLine(trimmed)
			}
		}
		if len(info.Frames) >= MaxCrashFrames {
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			if frame := parseCrashASANFrame(trimmed); frame != "" {
				info.Frames = append(info.Frames, frame)
			}
			continue
		}
		if m := crashPythonFileRE.FindStringSubmatch(trimmed); m != nil {
			lineNum, err := strconv.Atoi(m[2])
			if err == nil && lineNum > 0 {
				loc := path.Base(strings.ReplaceAll(m[1], "\\", "/")) + ":" + strconv.Itoa(lineNum)
				fn := normalizeCrashFunc(m[3])
				if fn != "" {
					info.Frames = append(info.Frames, fn+" "+loc)
				} else {
					info.Frames = append(info.Frames, loc)
				}
			}
			continue
		}
		// Go runtime stack frames are a function line followed by a
		// tab-indented file:line line.
		if i+1 < len(lines) && crashGoFuncLineRE.MatchString(trimmed) && !strings.Contains(trimmed, "ERROR:") {
			next := strings.TrimSpace(lines[i+1])
			if loc, ok := parseCrashFileLineOnly(next); ok {
				fn := normalizeCrashFunc(trimmed)
				if fn != "" {
					info.Frames = append(info.Frames, fn+" "+loc)
				} else {
					info.Frames = append(info.Frames, loc)
				}
				i++
				continue
			}
		}
		if strings.HasPrefix(trimmed, "at ") {
			if frame := canonicalCrashFrameFromText(strings.TrimSpace(strings.TrimPrefix(trimmed, "at "))); frame != "" {
				info.Frames = append(info.Frames, frame)
			}
			continue
		}
		if frame := canonicalCrashFrameFromText(trimmed); frame != "" {
			info.Frames = append(info.Frames, frame)
		}
	}
	text := raw + "\n" + info.Signature + "\n" + strings.Join(info.Frames, "\n")
	info.FaultClass = classifyCrashFault(text)
	return info
}

func canonicalSanitizerName(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "addresssanitizer":
		return "AddressSanitizer"
	case "undefinedbehaviorsanitizer":
		return "UndefinedBehaviorSanitizer"
	case "threadsanitizer":
		return "ThreadSanitizer"
	case "memorysanitizer":
		return "MemorySanitizer"
	case "leaksanitizer":
		return "LeakSanitizer"
	case "hwaddresssanitizer":
		return "HWAddressSanitizer"
	}
	return strings.TrimSpace(name)
}

func parseCrashASANFrame(line string) string {
	rest := strings.TrimSpace(strings.TrimPrefix(line, "#"))
	j := 0
	for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' {
		j++
	}
	if j == 0 {
		return ""
	}
	rest = strings.TrimSpace(rest[j:])
	if fields := strings.Fields(rest); len(fields) > 0 && strings.HasPrefix(fields[0], "0x") {
		rest = strings.TrimSpace(strings.TrimPrefix(rest, fields[0]))
	}
	rest = strings.TrimSpace(rest)
	rest = strings.TrimPrefix(rest, "in ")
	if rest == "" {
		return ""
	}
	return canonicalCrashFrameFromText(rest)
}

func canonicalCrashFrameFromText(text string) string {
	text = strings.TrimSpace(text)
	if text == "" {
		return ""
	}
	if strings.HasSuffix(text, ")") {
		if idx := strings.LastIndex(text, "("); idx > 0 {
			inner := strings.TrimSpace(text[idx+1 : len(text)-1])
			if funcPart, loc, ok := parseCrashLocationFromText(inner); ok {
				outer := strings.TrimSpace(text[:idx])
				if fn := normalizeCrashFunc(outer); fn != "" {
					return fn + " " + loc
				}
				if fn := normalizeCrashFunc(funcPart); fn != "" {
					return fn + " " + loc
				}
				return loc
			}
		}
	}
	funcPart, loc, ok := parseCrashLocationFromText(text)
	if !ok {
		return ""
	}
	if fn := normalizeCrashFunc(funcPart); fn != "" {
		return fn + " " + loc
	}
	return loc
}

func parseCrashLocationFromText(text string) (string, string, bool) {
	tokens := strings.Fields(strings.TrimSpace(text))
	for i := len(tokens) - 1; i >= 0; i-- {
		file, line, ok := splitCrashLocationToken(tokens[i])
		if !ok {
			continue
		}
		funcPart := strings.TrimSpace(strings.Join(tokens[:i], " "))
		return funcPart, file + ":" + strconv.Itoa(line), true
	}
	return "", "", false
}

func parseCrashFileLineOnly(line string) (string, bool) {
	tokens := strings.Fields(strings.TrimSpace(line))
	for i := len(tokens) - 1; i >= 0; i-- {
		file, lineNum, ok := splitCrashLocationToken(tokens[i])
		if ok {
			return file + ":" + strconv.Itoa(lineNum), true
		}
	}
	return "", false
}

func splitCrashLocationToken(tok string) (string, int, bool) {
	tok = strings.TrimSpace(tok)
	tok = strings.Trim(tok, "(),;[]")
	if tok == "" {
		return "", 0, false
	}
	if idx := strings.Index(tok, "+"); idx > 0 {
		tok = tok[:idx]
	}
	parts := strings.Split(tok, ":")
	if len(parts) < 2 {
		return "", 0, false
	}
	last := parts[len(parts)-1]
	lineIdx := -1
	if len(parts) >= 3 && isCrashDigits(last) && isCrashDigits(parts[len(parts)-2]) {
		lineIdx = len(parts) - 2
	} else if isCrashDigits(last) {
		lineIdx = len(parts) - 1
	} else if len(parts) >= 3 && isCrashDigits(parts[len(parts)-2]) {
		lineIdx = len(parts) - 2
	}
	if lineIdx < 1 {
		return "", 0, false
	}
	n, err := strconv.Atoi(parts[lineIdx])
	if err != nil || n <= 0 {
		return "", 0, false
	}
	filePart := strings.Join(parts[:lineIdx], ":")
	filePart = strings.Trim(filePart, `"'`)
	if filePart == "" || strings.ContainsAny(filePart, " \t") {
		return "", 0, false
	}
	filePart = strings.ReplaceAll(filePart, "\\", "/")
	base := path.Base(filePart)
	if base == "" || base == "." || base == "/" {
		return "", 0, false
	}
	if !strings.Contains(base, ".") && !strings.Contains(filePart, "/") {
		return "", 0, false
	}
	return base, n, true
}

func isCrashDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func normalizeCrashFunc(name string) string {
	name = strings.TrimSpace(strings.ToValidUTF8(name, ""))
	if name == "" {
		return ""
	}
	name = strings.TrimPrefix(name, "in ")
	name = strings.TrimSpace(name)
	if strings.HasSuffix(strings.ToLower(name), " at") {
		name = strings.TrimSpace(name[:len(name)-3])
	}
	name = crashHexRE.ReplaceAllString(name, "0xADDR")
	if idx := strings.Index(name, "+0x"); idx > 0 {
		name = strings.TrimSpace(name[:idx])
	}
	if idx := strings.LastIndex(name, "("); idx > 0 && strings.HasSuffix(name, ")") {
		name = strings.TrimSpace(name[:idx])
	}
	name = strings.ReplaceAll(name, " ", "")
	name = truncateRunes(name, 200)
	return name
}

func normalizeCrashLine(line string) string {
	s := strings.TrimSpace(strings.ToValidUTF8(line, ""))
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = crashTimestampRE.ReplaceAllString(s, " ")
	s = crashPIDRE.ReplaceAllString(s, " ")
	s = crashThreadRE.ReplaceAllString(s, " ")
	s = crashRegisterRE.ReplaceAllString(s, " ")
	s = crashHexRE.ReplaceAllString(s, "0xADDR")
	fields := strings.Fields(s)
	for i, tok := range fields {
		if strings.Contains(tok, "://") {
			continue
		}
		if strings.ContainsAny(tok, `/\`) {
			replaced := strings.ReplaceAll(tok, `\`, "/")
			parts := strings.Split(replaced, "/")
			if base := parts[len(parts)-1]; base != "" {
				fields[i] = base
			}
		}
	}
	out := strings.TrimSpace(strings.Join(fields, " "))
	return truncateRunes(out, 240)
}

func firstNonEmptyNormalizedCrashLine(raw string) string {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	raw = strings.ReplaceAll(raw, "\r", "\n")
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.EqualFold(trimmed, "registers:") || strings.EqualFold(trimmed, "registers") {
			continue
		}
		norm := normalizeCrashLine(trimmed)
		if norm != "" {
			return norm
		}
	}
	return ""
}

func normalizeFaultType(raw string) string {
	s := strings.ToLower(strings.TrimSpace(strings.ToValidUTF8(raw, "")))
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "_", "-")
	s = strings.Join(strings.Fields(s), "-")
	switch s {
	case "out-of-memory", "outofmemory":
		return CrashFaultOOM
	case "null-pointer-dereference", "null-pointer", "nullpointer":
		return CrashFaultNullDeref
	case CrashFaultHeapBufferOverflow, CrashFaultStackBufferOverflow, CrashFaultStackOverflow,
		CrashFaultUseAfterFree, CrashFaultNullDeref, CrashFaultAssertion, CrashFaultTimeout,
		CrashFaultOOM, CrashFaultCrash:
		return s
	}
	// Caller-supplied fault types are untrusted metadata. Only canonical
	// fault-class tokens are ever persisted or used in hash normalization;
	// arbitrary text (including possible secret material) is discarded.
	return ""
}

func resolveCrashFaultType(explicit, stackClass string) string {
	e := normalizeFaultType(explicit)
	sc := normalizeFaultType(stackClass)
	if e == "" || e == CrashFaultCrash || e == "unknown" {
		if sc != "" && sc != CrashFaultCrash {
			return sc
		}
	}
	if e != "" {
		return e
	}
	if sc != "" {
		return sc
	}
	return CrashFaultCrash
}

func validCrashFaultClass(class string) bool {
	switch class {
	case CrashFaultHeapBufferOverflow, CrashFaultStackBufferOverflow, CrashFaultStackOverflow,
		CrashFaultUseAfterFree, CrashFaultNullDeref, CrashFaultAssertion, CrashFaultTimeout,
		CrashFaultOOM, CrashFaultCrash:
		return true
	}
	return false
}

func classifyCrashFault(text string) string {
	if strings.TrimSpace(text) == "" {
		return ""
	}
	lower := strings.ToLower(text)
	switch {
	case strings.Contains(lower, CrashFaultHeapBufferOverflow):
		return CrashFaultHeapBufferOverflow
	case strings.Contains(lower, CrashFaultStackBufferOverflow):
		return CrashFaultStackBufferOverflow
	case strings.Contains(lower, CrashFaultUseAfterFree):
		return CrashFaultUseAfterFree
	case strings.Contains(lower, CrashFaultStackOverflow):
		return CrashFaultStackOverflow
	case strings.Contains(lower, CrashFaultNullDeref) ||
		strings.Contains(lower, "null dereference") ||
		strings.Contains(lower, "null pointer") ||
		strings.Contains(lower, "nullpointer") ||
		strings.Contains(lower, "segv on unknown address 0x000000000000") ||
		strings.Contains(lower, "address 0x000000000000"):
		return CrashFaultNullDeref
	case strings.Contains(lower, "assertion") ||
		strings.Contains(lower, "assert failed") ||
		strings.Contains(lower, "assert(") ||
		strings.Contains(lower, "runtime error: index out of range"):
		return CrashFaultAssertion
	case strings.Contains(lower, "timeout") ||
		strings.Contains(lower, "timed out") ||
		strings.Contains(lower, "deadline exceeded"):
		return CrashFaultTimeout
	case strings.Contains(lower, "out-of-memory") ||
		strings.Contains(lower, "out of memory") ||
		strings.Contains(lower, "cannot allocate memory") ||
		strings.Contains(lower, "memory exhausted") ||
		crashOOMWordRE.MatchString(lower):
		return CrashFaultOOM
	case strings.Contains(lower, "segv") ||
		strings.Contains(lower, "segmentation fault") ||
		strings.Contains(lower, "sigsegv") ||
		strings.Contains(lower, "fatal signal"):
		return CrashFaultCrash
	}
	return CrashFaultCrash
}

func sanitizeCrashText(raw string, redactor *vault.Redactor, maxBytes int) string {
	if redactor == nil {
		redactor = vault.NewRedactor()
	}
	s := strings.ToValidUTF8(raw, "")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\t' {
			b.WriteRune(r)
			continue
		}
		if r == 0 || r == 0x7f || r < 0x20 {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	out := redactSourceText(b.String(), "", redactor)
	out = sanitizeQueryPlainText(out)
	out = strings.TrimSpace(out)
	if maxBytes <= 0 {
		maxBytes = MaxCrashSummaryBytes
	}
	out = truncateUTF8Bytes(out, maxBytes)
	return strings.TrimSpace(out)
}

func sanitizeCrashLabel(raw string, redactor *vault.Redactor, maxRunes int) string {
	if maxRunes <= 0 {
		maxRunes = MaxCrashReasonRunes
	}
	s := sanitizeCrashText(raw, redactor, maxRunes*4)
	s = strings.Join(strings.Fields(s), " ")
	return truncateRunes(strings.TrimSpace(s), maxRunes)
}

func redactCrashInputBytes(data []byte, redactor *vault.Redactor) []byte {
	if redactor == nil {
		redactor = vault.NewRedactor()
	}
	out := redactor.RedactBytes(append([]byte(nil), data...))
	if utf8.Valid(out) {
		out = []byte(redactSourceText(string(out), "", redactor))
	}
	return out
}

func parseCrashTime(raw string) time.Time {
	t, err := time.Parse(crashTimeLayout, strings.TrimSpace(raw))
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

func (s *CrashService) appendCrashEvent(ctx context.Context, kind, engagementID, runID, nodeID string, payload any) error {
	if s == nil || s.Store == nil {
		return errors.New("research: crash store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	actorID := strings.TrimSpace(engagementID)
	if actorID == "" {
		actorID = "research"
	}
	var runPtr *string
	if run := strings.TrimSpace(runID); run != "" {
		runPtr = &run
	}
	_, err = s.Store.AppendEvent(ctx, domain.Event{
		RunID:       runPtr,
		Ts:          s.nowUTC(),
		Kind:        kind,
		ActorType:   domain.EventActorSystem,
		ActorID:     actorID,
		NodeID:      nodeID,
		PayloadJSON: string(encoded),
	})
	if err != nil {
		return fmt.Errorf("research: append %s event: %w", kind, err)
	}
	return nil
}

func (s *CrashService) crashRunID(ctx context.Context, campaign *domain.FuzzCampaign) string {
	if s == nil || s.Store == nil || campaign == nil {
		return ""
	}
	return CampaignRunID(ctx, s.Store, campaign)
}

func (s *CrashService) getCrashByID(ctx context.Context, id string) (*domain.FuzzCrash, error) {
	var c domain.FuzzCrash
	var status, createdAt, updatedAt string
	err := s.Store.DB().QueryRowContext(ctx,
		`SELECT id, campaign_id, engagement_id, stack_hash, crash_input_artifact_id,
		 minimized_input_artifact_id, triage_json, status, finding_id, created_at, updated_at
		 FROM fuzz_crashes WHERE id=?`, id).
		Scan(&c.ID, &c.CampaignID, &c.EngagementID, &c.StackHash, &c.CrashInputArtifactID,
			&c.MinimizedInputArtifactID, &c.TriageJSON, &status, &c.FindingID, &createdAt, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	c.Status = domain.FuzzCrashStatus(status)
	if !c.Status.Valid() {
		return nil, fmt.Errorf("stored fuzz crash %s has invalid status %q", c.ID, status)
	}
	c.CreatedAt = parseCrashTime(createdAt)
	c.UpdatedAt = parseCrashTime(updatedAt)
	return &c, nil
}

func (s *CrashService) findCrashByStackHash(ctx context.Context, campaignID, stackHash string) (*domain.FuzzCrash, error) {
	crashes, err := s.Store.ListFuzzCrashesByCampaign(ctx, campaignID)
	if err != nil {
		return nil, err
	}
	for i := range crashes {
		if crashes[i].StackHash == stackHash {
			c := crashes[i]
			return &c, nil
		}
	}
	return nil, nil
}

func (s *CrashService) loadCampaignForCrash(ctx context.Context, crash *domain.FuzzCrash) (*domain.FuzzCampaign, error) {
	campaign, err := s.Store.GetFuzzCampaign(ctx, crash.CampaignID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: crash campaign not found", ErrScopeDenied)
		}
		return nil, err
	}
	if campaign == nil || campaign.EngagementID != crash.EngagementID {
		return nil, fmt.Errorf("%w: crash campaign outside engagement", ErrScopeDenied)
	}
	return campaign, nil
}

// IngestCrash validates the campaign/engagement, bounds and redacts the crash
// input, stores an untrusted crash input artifact, computes the normalized
// stack hash, dedupes by (campaign, stack_hash), and records sanitized triage
// metadata plus an IDs/hash-only fuzz_crash event. It never executes input.
func (s *CrashService) IngestCrash(ctx context.Context, in CrashInput) (*domain.FuzzCrash, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil {
		return nil, false, errors.New("research: crash store is not configured")
	}
	if s.Artifacts == nil {
		return nil, false, errors.New("research: crash artifacts store is not configured")
	}
	campaignID := strings.TrimSpace(in.CampaignID)
	engagementID := strings.TrimSpace(in.EngagementID)
	if err := validateBuildIDField("campaign id", campaignID, true); err != nil {
		return nil, false, err
	}
	if err := validateBuildIDField("engagement id", engagementID, true); err != nil {
		return nil, false, err
	}
	if len(in.Input) > MaxCrashInputBytes {
		return nil, false, fmt.Errorf("research: crash input exceeds %d bytes", MaxCrashInputBytes)
	}
	campaign, err := s.Store.GetFuzzCampaign(ctx, campaignID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, false, fmt.Errorf("%w: fuzz campaign not found", ErrScopeDenied)
		}
		return nil, false, err
	}
	if campaign == nil || campaign.EngagementID != engagementID {
		return nil, false, fmt.Errorf("%w: crash campaign outside engagement", ErrScopeDenied)
	}

	redactor := s.redactor()
	rawStack := truncateUTF8Bytes(in.RawStack, MaxCrashStackBytes)
	info := normalizeCrashStack(rawStack, in.FaultType)
	faultType := resolveCrashFaultType(in.FaultType, info.FaultClass)
	faultType = normalizeFaultType(faultType)
	if faultType == "" {
		faultType = CrashFaultCrash
	}
	// Preserve the documented empty-stack fallback when the caller supplied a
	// non-canonical/secret fault token: stackHash normalizes it away and falls
	// back to the safe literal instead of hashing raw caller text.
	hashFaultType := in.FaultType
	if info.Signature != "" || len(info.Frames) > 0 {
		hashFaultType = faultType
	}
	stackHashValue := stackHash(rawStack, hashFaultType)

	summarySource := rawStack
	if strings.TrimSpace(summarySource) == "" {
		summarySource = truncateUTF8Bytes(string(in.RunnerOutput), MaxCrashStackBytes)
	}
	if strings.TrimSpace(summarySource) == "" {
		summarySource = faultType
	}
	summary := sanitizeCrashText(summarySource, redactor, MaxCrashSummaryBytes)
	frames := make([]string, 0, len(info.Frames))
	for _, frame := range info.Frames {
		if len(frames) >= MaxCrashFrames {
			break
		}
		if cleaned := sanitizeCrashLabel(frame, redactor, MaxCrashFrameRunes); cleaned != "" {
			frames = append(frames, cleaned)
		}
	}
	record := crashTriageRecord{
		FaultType: faultType,
		Summary:   summary,
		Frames:    frames,
		Source:    "runner",
	}
	triageJSON, err := json.Marshal(record)
	if err != nil {
		return nil, false, fmt.Errorf("research: encode crash triage: %w", err)
	}
	runID := s.crashRunID(ctx, campaign)

	existing, err := s.findCrashByStackHash(ctx, campaignID, stackHashValue)
	if err != nil {
		return nil, false, err
	}
	if existing != nil {
		payload := fuzzCrashEventPayload{
			CrashID: existing.ID, CampaignID: campaignID, EngagementID: engagementID,
			StackHash: stackHashValue, Status: string(existing.Status),
		}
		if err := s.appendCrashEvent(ctx, "fuzz_crash", engagementID, runID, campaign.NodeID, payload); err != nil {
			return nil, false, err
		}
		return existing, false, nil
	}

	redactedInput := redactCrashInputBytes(in.Input, redactor)
	art, err := s.Artifacts.Put(ctx, "", "fuzz:"+campaignID+":input",
		domain.ArtifactUntrusted, "application/octet-stream", redactedInput)
	if err != nil {
		return nil, false, fmt.Errorf("research: store crash input artifact: %w", err)
	}
	now := s.nowUTC()
	crash := domain.FuzzCrash{
		ID:                   uuid.NewString(),
		CampaignID:           campaignID,
		EngagementID:         engagementID,
		StackHash:            stackHashValue,
		CrashInputArtifactID: art.ID,
		TriageJSON:           string(triageJSON),
		Status:               domain.FuzzCrashStatusNew,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	stored, created, err := s.Store.UpsertFuzzCrashByStackHash(ctx, crash)
	if err != nil {
		_, _ = s.Artifacts.DeleteIfUnreferenced(ctx, art.ID)
		return nil, false, err
	}
	if !created {
		_, _ = s.Artifacts.DeleteIfUnreferenced(ctx, art.ID)
		payload := fuzzCrashEventPayload{
			CrashID: stored.ID, CampaignID: campaignID, EngagementID: engagementID,
			StackHash: stored.StackHash, Status: string(stored.Status),
		}
		if err := s.appendCrashEvent(ctx, "fuzz_crash", engagementID, runID, campaign.NodeID, payload); err != nil {
			return nil, false, err
		}
		return &stored, false, nil
	}
	payload := fuzzCrashEventPayload{
		CrashID: stored.ID, CampaignID: campaignID, EngagementID: engagementID,
		StackHash: stored.StackHash, Status: string(stored.Status),
	}
	if err := s.appendCrashEvent(ctx, "fuzz_crash", engagementID, runID, campaign.NodeID, payload); err != nil {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, _ = s.Store.DB().ExecContext(cleanupCtx, `DELETE FROM fuzz_crashes WHERE id=?`, stored.ID)
		_, _ = s.Artifacts.DeleteIfUnreferenced(cleanupCtx, art.ID)
		return nil, false, err
	}
	return &stored, true, nil
}

func loadCrashTriageRecord(raw string) (crashTriageRecord, error) {
	rec := crashTriageRecord{Frames: []string{}}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" {
		return rec, nil
	}
	if err := json.Unmarshal([]byte(trimmed), &rec); err != nil {
		return crashTriageRecord{}, fmt.Errorf("research: invalid stored crash triage JSON: %w", err)
	}
	if rec.Frames == nil {
		rec.Frames = []string{}
	}
	return rec, nil
}

func validateTriageAdvisory(in TriageAdvisory, redactor *vault.Redactor) (TriageAdvisory, bool, error) {
	raw := strings.TrimSpace(in.RawJSON)
	if raw != "" {
		parsed, err := ParseTriageAdvisoryJSON([]byte(raw))
		if err != nil {
			return TriageAdvisory{}, false, fmt.Errorf("research: invalid triage advisory JSON: %w", err)
		}
		in = parsed
	}
	if strings.TrimSpace(in.RootCause) == "" && strings.TrimSpace(in.FaultClass) == "" &&
		strings.TrimSpace(in.Reasoning) == "" && in.Confidence == 0 {
		return TriageAdvisory{}, false, nil
	}
	if math.IsNaN(in.Confidence) || math.IsInf(in.Confidence, 0) || in.Confidence < 0 || in.Confidence > 1 {
		return TriageAdvisory{}, false, errors.New("research: triage advisory confidence must be between 0 and 1")
	}
	faultClass := normalizeFaultType(in.FaultClass)
	if !validCrashFaultClass(faultClass) {
		return TriageAdvisory{}, false, errors.New("research: triage advisory fault_class is invalid")
	}
	rootCause := sanitizeCrashText(in.RootCause, redactor, MaxCrashAdvisoryRootCauseBytes)
	if rootCause == "" {
		return TriageAdvisory{}, false, errors.New("research: triage advisory root_cause is required")
	}
	reasoning := sanitizeCrashText(in.Reasoning, redactor, MaxCrashAdvisoryReasoningBytes)
	if reasoning == "" {
		return TriageAdvisory{}, false, errors.New("research: triage advisory reasoning is required")
	}
	return TriageAdvisory{
		RootCause: rootCause, FaultClass: faultClass,
		Confidence: in.Confidence, Reasoning: reasoning,
	}, true, nil
}

// Triage classifies the crash fault from sanitizer signatures, optionally
// stores a validated/redacted agent advisory labeled agent_advisory, updates
// the crash status to triaged|duplicate|rejected, and appends an IDs/hash-only
// research_crash_triaged event.
func (s *CrashService) Triage(ctx context.Context, crashID string, opts TriageOptions) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil {
		return errors.New("research: crash store is not configured")
	}
	crashID = strings.TrimSpace(crashID)
	if crashID == "" {
		return errors.New("research: crash id is required")
	}
	crash, err := s.getCrashByID(ctx, crashID)
	if err != nil {
		return err
	}
	campaign, err := s.loadCampaignForCrash(ctx, crash)
	if err != nil {
		return err
	}
	target := domain.FuzzCrashStatus(strings.TrimSpace(opts.Status))
	if target == "" {
		target = domain.FuzzCrashStatusTriaged
	}
	switch target {
	case domain.FuzzCrashStatusTriaged, domain.FuzzCrashStatusDuplicate, domain.FuzzCrashStatusRejected:
	default:
		return fmt.Errorf("research: invalid crash triage status %q", opts.Status)
	}
	if !crash.Status.CanTransitionTo(target) {
		return fmt.Errorf("%w: fuzz crash %s cannot transition from %s to %s",
			store.ErrConflict, crash.ID, crash.Status, target)
	}
	rec, err := loadCrashTriageRecord(crash.TriageJSON)
	if err != nil {
		return err
	}
	redactor := s.redactor()
	text := strings.Join([]string{
		rec.FaultType, rec.FaultClass, rec.Summary, strings.Join(rec.Frames, "\n"),
	}, "\n")
	ruleClass := classifyCrashFault(text)
	if ruleClass == "" || ruleClass == CrashFaultCrash {
		if explicit := normalizeFaultType(rec.FaultType); explicit != "" && explicit != CrashFaultCrash {
			ruleClass = explicit
		} else if ruleClass == "" {
			ruleClass = CrashFaultCrash
		}
	}
	rec.FaultType = normalizeFaultType(rec.FaultType)
	if rec.FaultType == "" {
		rec.FaultType = ruleClass
	}
	rec.FaultClass = ruleClass
	rec.Summary = sanitizeCrashText(rec.Summary, redactor, MaxCrashSummaryBytes)
	frames := make([]string, 0, len(rec.Frames))
	for _, frame := range rec.Frames {
		if len(frames) >= MaxCrashFrames {
			break
		}
		if cleaned := sanitizeCrashLabel(frame, redactor, MaxCrashFrameRunes); cleaned != "" {
			frames = append(frames, cleaned)
		}
	}
	rec.Frames = frames

	advisory, present, err := validateTriageAdvisory(opts.Advisory, redactor)
	if err != nil {
		return err
	}
	if present {
		rec.Source = "agent_advisory"
		rec.Advisory = &crashTriageAdvisory{
			RootCause: advisory.RootCause, FaultClass: advisory.FaultClass,
			Confidence: advisory.Confidence, Reasoning: advisory.Reasoning,
			Source: "agent_advisory",
		}
	} else if strings.TrimSpace(rec.Source) == "" {
		rec.Source = "runner"
	}
	if reason := sanitizeCrashLabel(opts.Reason, redactor, MaxCrashReasonRunes); reason != "" {
		rec.Reason = reason
	} else if target == domain.FuzzCrashStatusDuplicate || target == domain.FuzzCrashStatusRejected {
		rec.Reason = string(target)
	}
	encoded, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("research: encode crash triage: %w", err)
	}
	if len(encoded) > MaxCrashTriageJSONBytes {
		return errors.New("research: crash triage JSON exceeds size bound")
	}
	now := s.nowUTC()
	origStatus := crash.Status
	origTriage := crash.TriageJSON
	origMinimized := crash.MinimizedInputArtifactID
	origFinding := crash.FindingID
	origUpdated := crash.UpdatedAt
	crash.Status = target
	crash.TriageJSON = string(encoded)
	crash.UpdatedAt = now
	if err := s.Store.UpdateFuzzCrash(ctx, *crash); err != nil {
		return err
	}
	runID := s.crashRunID(ctx, campaign)
	eventErr := s.appendCrashEvent(ctx, "research_crash_triaged", crash.EngagementID, runID, campaign.NodeID,
		crashTriageEventPayload{
			CrashID: crash.ID, CampaignID: crash.CampaignID, EngagementID: crash.EngagementID,
			StackHash: crash.StackHash, Status: string(target),
		})
	if eventErr != nil {
		restoreErr := s.restoreFuzzCrashState(ctx, crash.ID, origStatus, origTriage, origMinimized, origFinding, origUpdated)
		return errors.Join(eventErr, restoreErr)
	}
	return nil
}

func encodeCrashStringArray(values []string, redactor *vault.Redactor, maxRunes int) (string, error) {
	out := make([]string, 0, len(values))
	for _, value := range values {
		cleaned := sanitizeCrashLabel(value, redactor, maxRunes)
		if cleaned != "" {
			out = append(out, cleaned)
		}
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

func buildCrashFindingMetadata(draftMeta string, crash *domain.FuzzCrash, triage crashTriageRecord, redactor *vault.Redactor) (string, error) {
	const maxFindingMetadataBytes = 64 << 10
	// Enforce the size bound before redaction/JSON parsing so an oversized
	// untrusted draft cannot allocate/parse unbounded metadata.
	if len(draftMeta) > maxFindingMetadataBytes {
		return "", fmt.Errorf("research: finding metadata exceeds %d bytes", maxFindingMetadataBytes)
	}
	meta := map[string]any{}
	trimmed := strings.TrimSpace(draftMeta)
	if trimmed != "" && trimmed != "{}" {
		redacted := redactor.RedactString(trimmed)
		var obj map[string]any
		if err := json.Unmarshal([]byte(redacted), &obj); err != nil || obj == nil {
			return "", errors.New("research: finding metadata must be a JSON object")
		}
		meta = obj
	}
	meta["crash_id"] = crash.ID
	meta["campaign_id"] = crash.CampaignID
	meta["stack_hash"] = crash.StackHash
	if triage.FaultClass != "" {
		meta["fault_class"] = triage.FaultClass
	} else if triage.FaultType != "" {
		meta["fault_class"] = triage.FaultType
	}
	if crash.MinimizedInputArtifactID != "" {
		meta["minimized_input_artifact_id"] = crash.MinimizedInputArtifactID
	}
	if triage.Minimizer != "" {
		meta["minimizer"] = triage.Minimizer
	}
	encoded, err := json.Marshal(meta)
	if err != nil {
		return "", fmt.Errorf("research: encode finding metadata: %w", err)
	}
	if len(encoded) > 64<<10 {
		return "", errors.New("research: finding metadata exceeds size bound")
	}
	return string(encoded), nil
}

func (s *CrashService) createCrashEvidence(ctx context.Context, crash *domain.FuzzCrash,
	findingID, runID, artifactID, role, title string, triage crashTriageRecord, now time.Time) error {
	rec, err := s.Store.GetArtifact(ctx, artifactID)
	if err != nil {
		return fmt.Errorf("research: crash evidence artifact unavailable: %w", err)
	}
	if rec == nil || rec.Trust != domain.ArtifactUntrusted {
		return errors.New("research: crash evidence artifact must be untrusted")
	}
	prov := map[string]any{
		"crash_id":                crash.ID,
		"campaign_id":             crash.CampaignID,
		"stack_hash":              crash.StackHash,
		"artifact_role":           role,
		"crash_input_artifact_id": crash.CrashInputArtifactID,
		"source":                  "fuzz_crash",
	}
	if crash.MinimizedInputArtifactID != "" {
		prov["minimized_input_artifact_id"] = crash.MinimizedInputArtifactID
	}
	if triage.FaultClass != "" {
		prov["fault_class"] = triage.FaultClass
	}
	if triage.Minimizer != "" {
		prov["minimizer"] = triage.Minimizer
	}
	encodedProv, err := json.Marshal(prov)
	if err != nil {
		return fmt.Errorf("research: encode crash evidence provenance: %w", err)
	}
	redactor := s.redactor()
	evidence := domain.Evidence{
		ID:             uuid.NewString(),
		EngagementID:   crash.EngagementID,
		RunID:          runID,
		FindingID:      findingID,
		Kind:           domain.EvidenceKindCrash,
		Title:          sanitizeCrashLabel(title, redactor, 240),
		ArtifactID:     artifactID,
		SHA256:         rec.SHA256,
		ProvenanceJSON: string(encodedProv),
		Trust:          domain.EvidenceTrustUntrusted,
		Citation:       truncateRunes("crash:"+crash.ID, 240),
		CreatedAt:      now,
	}
	if err := s.Store.CreateEvidence(ctx, evidence); err != nil {
		return err
	}
	return nil
}

func (s *CrashService) validateAffectedAssetIDs(ctx context.Context, engagementID string, ids []string) error {
	if len(ids) > 100 {
		return errors.New("research: too many affected asset ids")
	}
	seen := map[string]bool{}
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" || id != raw || len(id) > 256 || hasControlRune(id) {
			return errors.New("research: invalid affected asset id")
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		owned := false
		asset, err := s.Store.GetAsset(ctx, id)
		if err == nil && asset != nil && asset.EngagementID == engagementID {
			owned = true
		} else if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if !owned {
			src, srcErr := s.Store.GetSourceAsset(ctx, id)
			if srcErr == nil && src != nil && src.EngagementID == engagementID {
				owned = true
			} else if srcErr != nil && !errors.Is(srcErr, store.ErrNotFound) {
				return srcErr
			}
		}
		if !owned {
			return fmt.Errorf("%w: affected asset is missing or outside engagement", ErrScopeDenied)
		}
	}
	return nil
}

func formatCrashTime(t time.Time) string {
	return t.UTC().Format(crashTimeLayout)
}

func (s *CrashService) restoreFuzzCrashState(ctx context.Context, crashID string, status domain.FuzzCrashStatus, triageJSON, minimizedArtifactID, findingID string, updatedAt time.Time) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_, err := s.Store.DB().ExecContext(cleanupCtx,
		`UPDATE fuzz_crashes SET status=?, triage_json=?, minimized_input_artifact_id=?, finding_id=?, updated_at=? WHERE id=?`,
		string(status), triageJSON, minimizedArtifactID, findingID, formatCrashTime(updatedAt), crashID)
	return err
}

func (s *CrashService) compensateFinding(ctx context.Context, findingID string) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_, _ = s.Store.DB().ExecContext(cleanupCtx, `DELETE FROM evidence WHERE finding_id=?`, findingID)
	_ = s.Store.DeleteFinding(cleanupCtx, findingID)
}

// ConvertToFinding creates a canonical candidate finding with
// verification_policy research_repro (never verified), links crash evidence
// (original and minimized artifacts plus stack hash/provenance), marks the
// crash converted_finding, and appends an IDs-only finding_candidate event.
// It never verifies the finding.
func (s *CrashService) ConvertToFinding(ctx context.Context, crashID string, req ConvertRequest) (*domain.Finding, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.Store == nil {
		return nil, errors.New("research: crash store is not configured")
	}
	if s.Artifacts == nil {
		return nil, errors.New("research: crash artifacts store is not configured")
	}
	crashID = strings.TrimSpace(crashID)
	if crashID == "" {
		return nil, errors.New("research: crash id is required")
	}
	crash, err := s.getCrashByID(ctx, crashID)
	if err != nil {
		return nil, err
	}
	campaign, err := s.loadCampaignForCrash(ctx, crash)
	if err != nil {
		return nil, err
	}
	runID, err := ResolveCrashRunScope(ctx, s.Store, crash, campaign, req.FindingDraft.RunID)
	if err != nil {
		return nil, err
	}
	now := s.nowUTC()
	eng, err := s.Store.GetEngagement(ctx, crash.EngagementID)
	if err != nil || eng == nil || eng.Status != domain.EngagementActive || !eng.Authorized(now) {
		return nil, fmt.Errorf("%w: engagement unavailable for crash conversion", ErrEngagementNotAuthorized)
	}
	if !crash.Status.CanTransitionTo(domain.FuzzCrashStatusConvertedFinding) || crash.FindingID != "" {
		return nil, fmt.Errorf("%w: fuzz crash %s is %s", store.ErrConflict, crash.ID, crash.Status)
	}
	if strings.TrimSpace(crash.CrashInputArtifactID) == "" {
		return nil, errors.New("research: crash has no input artifact")
	}
	triage, err := loadCrashTriageRecord(crash.TriageJSON)
	if err != nil {
		return nil, err
	}
	redactor := s.redactor()
	faultClass := triage.FaultClass
	if faultClass == "" {
		faultClass = normalizeFaultType(triage.FaultType)
	}
	if faultClass == "" {
		faultClass = CrashFaultCrash
	}
	draft := req.FindingDraft
	if math.IsNaN(draft.Confidence) || math.IsInf(draft.Confidence, 0) || draft.Confidence < 0 || draft.Confidence > 1 {
		return nil, errors.New("research: finding draft confidence must be between 0 and 1")
	}
	if err := s.validateAffectedAssetIDs(ctx, crash.EngagementID, draft.AffectedAssetIDs); err != nil {
		return nil, err
	}
	title := sanitizeCrashLabel(draft.Title, redactor, 240)
	if title == "" {
		title = sanitizeCrashLabel("Fuzz crash: "+faultClass, redactor, 240)
	}
	if !draft.Severity.Valid() {
		return nil, fmt.Errorf("research: finding draft severity %q is invalid", draft.Severity)
	}
	vulnClass := sanitizeCrashLabel(draft.VulnClass, redactor, 200)
	if vulnClass == "" {
		vulnClass = faultClass
	}
	summary := sanitizeCrashText(draft.Summary, redactor, 8000)
	if summary == "" {
		summary = sanitizeCrashText(triage.Summary, redactor, 8000)
	}
	impact := sanitizeCrashText(draft.Impact, redactor, 8000)
	remediation := sanitizeCrashText(draft.Remediation, redactor, 8000)
	cweJSON, err := encodeCrashStringArray(draft.CWEIDs, redactor, 64)
	if err != nil {
		return nil, err
	}
	cveJSON, err := encodeCrashStringArray(draft.CVEIDs, redactor, 64)
	if err != nil {
		return nil, err
	}
	attackJSON, err := encodeCrashStringArray(draft.AttackTechniqueIDs, redactor, 64)
	if err != nil {
		return nil, err
	}
	assetJSON, err := encodeCrashStringArray(draft.AffectedAssetIDs, redactor, 128)
	if err != nil {
		return nil, err
	}
	nodeID := strings.TrimSpace(draft.NodeID)
	if nodeID == "" {
		nodeID = strings.TrimSpace(campaign.NodeID)
	}
	agent := sanitizeCrashLabel(draft.ProvenanceAgent, redactor, 200)
	if agent == "" {
		agent = "research_crash"
	}
	provNode := sanitizeCrashLabel(draft.ProvenanceNode, redactor, 200)
	if provNode == "" {
		provNode = sanitizeCrashLabel(nodeID, redactor, 200)
	}
	metadataJSON, err := buildCrashFindingMetadata(draft.MetadataJSON, crash, triage, redactor)
	if err != nil {
		return nil, err
	}
	finding := domain.Finding{
		ID:                     uuid.NewString(),
		EngagementID:           crash.EngagementID,
		RunID:                  runID,
		NodeID:                 nodeID,
		Title:                  title,
		Severity:               draft.Severity,
		VulnClass:              vulnClass,
		Status:                 domain.FindingStatusCandidate,
		CWEIDsJSON:             cweJSON,
		CVEIDsJSON:             cveJSON,
		AttackTechniqueIDsJSON: attackJSON,
		AffectedAssetIDsJSON:   assetJSON,
		Summary:                summary,
		Impact:                 impact,
		Remediation:            remediation,
		Confidence:             draft.Confidence,
		ProvenanceAgent:        agent,
		ProvenanceNode:         provNode,
		VerificationPolicy:     domain.VerificationPolicyResearchRepro,
		VerificationRecordJSON: "{}",
		MetadataJSON:           metadataJSON,
		CreatedAt:              now,
		UpdatedAt:              now,
	}
	if err := finding.Validate(); err != nil {
		return nil, fmt.Errorf("research: invalid crash finding draft: %w", err)
	}
	if s.Caps == nil || s.Caps.Tracker == nil {
		return nil, errors.New("research: crash caps tracker is not configured")
	}
	if err := s.Caps.CheckAtCap(ctx, crash.EngagementID, runID, nodeID); err != nil {
		s.blockCrashForCap(ctx, runID, campaign, err)
		return nil, err
	}
	if err := s.Caps.CheckUsageTokens(ctx, crash.EngagementID, runID, nodeID); err != nil {
		s.blockCrashForCap(ctx, runID, campaign, err)
		return nil, err
	}
	if err := s.Caps.Consume(ctx, crash.EngagementID, runID, nodeID, domain.CapMetricActions, 1); err != nil {
		s.blockCrashForCap(ctx, runID, campaign, err)
		return nil, err
	}
	releaseActionCap := func() {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = s.Store.ReleaseCapCounter(cleanupCtx, crash.EngagementID, runID, domain.CapMetricActions, 1, s.nowUTC())
	}
	if err := s.Store.CreateFinding(ctx, finding); err != nil {
		releaseActionCap()
		return nil, err
	}
	rollback := func(cause error) (*domain.Finding, error) {
		s.compensateFinding(ctx, finding.ID)
		releaseActionCap()
		return nil, cause
	}
	if err := s.createCrashEvidence(ctx, crash, finding.ID, runID,
		crash.CrashInputArtifactID, "crash_input",
		"Fuzz crash input (stack "+crash.StackHash[:12]+")", triage, now); err != nil {
		return rollback(err)
	}
	if strings.TrimSpace(crash.MinimizedInputArtifactID) != "" {
		if err := s.createCrashEvidence(ctx, crash, finding.ID, runID,
			crash.MinimizedInputArtifactID, "minimized_input",
			"Minimized fuzz crash input (stack "+crash.StackHash[:12]+")", triage, now); err != nil {
			return rollback(err)
		}
	}
	origStatus := crash.Status
	origTriage := crash.TriageJSON
	origMinimized := crash.MinimizedInputArtifactID
	origFinding := crash.FindingID
	origUpdated := crash.UpdatedAt
	crash.Status = domain.FuzzCrashStatusConvertedFinding
	crash.FindingID = finding.ID
	crash.UpdatedAt = now
	if err := s.Store.UpdateFuzzCrash(ctx, *crash); err != nil {
		return rollback(err)
	}
	payload := findingCandidateEventPayload{
		FindingID: finding.ID, CrashID: crash.ID,
		CampaignID: crash.CampaignID, EngagementID: crash.EngagementID,
	}
	if err := s.appendCrashEvent(ctx, "finding_candidate", crash.EngagementID, runID, nodeID, payload); err != nil {
		restoreErr := s.restoreFuzzCrashState(ctx, crash.ID, origStatus, origTriage, origMinimized, origFinding, origUpdated)
		s.compensateFinding(ctx, finding.ID)
		releaseActionCap()
		return nil, errors.Join(err, restoreErr)
	}
	created, err := s.Store.GetFinding(ctx, finding.ID)
	if err != nil {
		return nil, err
	}
	return created, nil
}
