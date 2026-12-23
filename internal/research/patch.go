package research

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// Patch import bounds and trust defaults.
const (
	// MaxPatchDiffBytes caps one unified patch diff (512 KiB).
	MaxPatchDiffBytes = 512 << 10
	// MaxPatchDiffLines caps one unified patch diff line count (20000).
	MaxPatchDiffLines = 20000
	// MaxPatchProvenanceBytes caps provenance JSON/text (4 KiB).
	MaxPatchProvenanceBytes = 4 << 10
	// DefaultPatchImportTrust is the trust assigned when PatchImport omits it.
	DefaultPatchImportTrust = "curated"

	maxPatchURLLen        = 2048
	maxPatchCVEIDRunes    = 64
	maxPatchSourceRunes   = 256
	maxPatchTitleRunes    = 512
	maxPatchLicenseRunes  = 256
	maxPatchLicenseNote   = 1024
	maxPatchRefRunes      = 256
	maxPatchDiffPathRunes = 512
	patchDiffArtifactProv = "patch_diff"
)

var (
	// ErrPatchInvalid reports invalid patch metadata or a rejected diff.
	ErrPatchInvalid = errors.New("research: invalid patch import")
	// ErrPatchDiffRejected reports a malformed or unsafe unified diff.
	ErrPatchDiffRejected = errors.New("research: patch diff rejected")
	// ErrPatchTooLarge reports an oversized diff or line count.
	ErrPatchTooLarge = errors.New("research: patch exceeds limits")
)

var (
	patchCVEIDRE  = regexp.MustCompile(`(?i)^CVE-[0-9]{4}-[0-9]{4,}$`)
	patchHunkRE   = regexp.MustCompile(`^@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@(.*)$`)
	patchCVEAnyRE = regexp.MustCompile(`(?i)CVE-[0-9]{4}-[0-9]{4,}`)

	// Function signature heuristics for touched-function extraction.
	patchGoFuncRE      = regexp.MustCompile(`^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	patchPyFuncRE      = regexp.MustCompile(`^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	patchRbFuncRE      = regexp.MustCompile(`^\s*def\s+([A-Za-z_][A-Za-z0-9_?!]*)\b`)
	patchJSFuncRE      = regexp.MustCompile(`\bfunction\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(`)
	patchJSArrowRE     = regexp.MustCompile(`^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?\(`)
	patchGenericFuncRE = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{}]*\)\s*(?:\{|$)`)
)

var patchTokenRE = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)

var patchStopTokens = map[string]struct{}{
	"if": {}, "else": {}, "for": {}, "while": {}, "switch": {}, "case": {},
	"return": {}, "break": {}, "continue": {}, "func": {}, "function": {},
	"def": {}, "class": {}, "struct": {}, "interface": {}, "package": {},
	"import": {}, "from": {}, "include": {}, "define": {}, "int": {},
	"char": {}, "void": {}, "const": {}, "static": {}, "var": {}, "let": {},
	"new": {}, "delete": {}, "true": {}, "false": {}, "null": {}, "nil": {},
	"self": {}, "this": {}, "string": {}, "bool": {}, "byte": {}, "long": {},
	"short": {}, "float": {}, "double": {}, "unsigned": {}, "signed": {},
	"public": {}, "private": {}, "protected": {}, "final": {}, "async": {},
	"await": {}, "try": {}, "catch": {}, "throw": {}, "with": {}, "as": {},
	"in": {}, "is": {}, "not": {}, "and": {}, "or": {}, "sizeof": {},
	"size": {}, "type": {}, "auto": {}, "using": {}, "namespace": {},
}

func normalizePatchLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func patchLineTokens(s string) []string {
	seen := map[string]struct{}{}
	out := []string{}
	for _, tok := range patchTokenRE.FindAllString(s, -1) {
		lower := strings.ToLower(tok)
		if len(lower) < 2 {
			continue
		}
		if _, stop := patchStopTokens[lower]; stop {
			continue
		}
		if _, ok := seen[lower]; ok {
			continue
		}
		seen[lower] = struct{}{}
		out = append(out, lower)
	}
	sort.Strings(out)
	return out
}

func functionNameFromLine(line string) string {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") ||
		strings.HasPrefix(trimmed, "*") || strings.HasPrefix(trimmed, "#") {
		return ""
	}
	for _, re := range []*regexp.Regexp{patchGoFuncRE, patchPyFuncRE, patchRbFuncRE, patchJSFuncRE, patchJSArrowRE} {
		if m := re.FindStringSubmatch(trimmed); len(m) == 2 {
			return m[1]
		}
	}
	if strings.HasSuffix(trimmed, ";") {
		return ""
	}
	m := patchGenericFuncRE.FindStringSubmatch(trimmed)
	if len(m) != 2 {
		return ""
	}
	name := m[1]
	if _, stop := patchStopTokens[strings.ToLower(name)]; stop {
		return ""
	}
	switch strings.ToLower(name) {
	case "if", "for", "while", "switch", "catch", "return", "sizeof", "typeof", "else", "do", "case", "new", "delete", "function":
		return ""
	}
	if name == "" {
		return ""
	}
	return name
}

// PatchSignature is the deterministic pattern extracted from a unified diff.
type PatchSignature struct {
	CVEID            string   `json:"cve_id,omitempty"`
	Files            []string `json:"files"`
	RemovedLines     []string `json:"removed_lines"`
	AddedLines       []string `json:"added_lines"`
	TouchedFunctions []string `json:"touched_functions"`
	PatternTokens    []string `json:"pattern_tokens"`
}

// PatchImport is the input for importing one advisory patch record.
type PatchImport struct {
	CVEID          string
	Source         string
	Title          string
	RepoURL        string
	License        string
	LicenseNote    string
	PatchRef       string
	Trust          string
	ProvenanceJSON string
	Diff           []byte
	DiffArtifactID string
}

// PatchService imports, validates and searches KB patch records. It never
// fetches remote content and never stores raw secrets in patch artifacts.
type PatchService struct {
	Store     *store.Store
	Artifacts *artifacts.Store
	Redactor  *vault.Redactor
	Now       func() time.Time
}

func (s *PatchService) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *PatchService) redactor() *vault.Redactor {
	if s != nil && s.Redactor != nil {
		return s.Redactor
	}
	return vault.NewRedactor()
}

func (s *PatchService) configured() error {
	if s == nil || s.Store == nil || s.Artifacts == nil {
		return ErrQueryNotConfigured
	}
	return nil
}

type parsedDiffLine struct {
	kind    byte // ' ', '-', '+'
	content string
}

type parsedHunk struct {
	oldStart int
	oldCount int
	newStart int
	newCount int
	section  string
	file     string
	lines    []parsedDiffLine
}

type parsedUnifiedDiff struct {
	files []string
	hunks []parsedHunk
}

func patchDiffTooLarge(err error) error {
	return fmt.Errorf("%w: %w", ErrPatchTooLarge, err)
}

func patchDiffInvalid(reason string) error {
	return fmt.Errorf("%w: %s", ErrPatchDiffRejected, reason)
}

func validateDiffPath(raw string, allowDevNull bool) (string, error) {
	raw = strings.TrimSuffix(raw, "\r")
	if raw == "" {
		return "", ErrPatchDiffRejected
	}
	if strings.HasPrefix(raw, `"`) {
		return "", ErrPatchDiffRejected
	}
	if allowDevNull && raw == "/dev/null" {
		return "/dev/null", nil
	}
	if strings.Contains(raw, `\`) || strings.ContainsAny(raw, "\t\r\n") {
		return "", ErrPatchDiffRejected
	}
	for _, r := range raw {
		if r == 0 || r == 0x7f || unicode.IsControl(r) {
			return "", ErrPatchDiffRejected
		}
	}
	if !utf8.ValidString(raw) {
		return "", ErrPatchDiffRejected
	}
	if strings.HasPrefix(raw, "/") {
		return "", ErrPatchDiffRejected
	}
	p := raw
	if strings.HasPrefix(p, "a/") || strings.HasPrefix(p, "b/") {
		p = p[2:]
	}
	if utf8.RuneCountInString(p) > maxPatchDiffPathRunes {
		return "", ErrPatchDiffRejected
	}
	if err := domain.ValidateSourcePath(p); err != nil {
		return "", ErrPatchDiffRejected
	}
	return p, nil
}

func parseFileHeaderPath(raw string) (string, error) {
	pathPart := raw
	if idx := strings.IndexByte(raw, '\t'); idx >= 0 {
		// Timestamp after a tab is ignored; reject control characters in the
		// path part itself before validation.
		pathPart = raw[:idx]
	}
	pathPart = strings.TrimSpace(pathPart)
	if pathPart != raw && strings.ContainsAny(raw, "\x00\r\n") {
		return "", ErrPatchDiffRejected
	}
	return validateDiffPath(pathPart, true)
}

func parseGitDiffPaths(rest string) (string, string, error) {
	rest = strings.TrimSpace(rest)
	if rest == "" || strings.Contains(rest, `"`) || strings.ContainsAny(rest, "\x00\r\n") {
		return "", "", ErrPatchDiffRejected
	}
	fields := strings.Fields(rest)
	if len(fields) != 2 {
		return "", "", ErrPatchDiffRejected
	}
	a, err := validateDiffPath(fields[0], false)
	if err != nil {
		return "", "", err
	}
	b, err := validateDiffPath(fields[1], false)
	if err != nil {
		return "", "", err
	}
	return a, b, nil
}

func parseUnifiedDiff(diff []byte) (parsedUnifiedDiff, error) {
	var out parsedUnifiedDiff
	if len(diff) == 0 {
		return out, patchDiffInvalid("empty_diff")
	}
	if len(diff) > MaxPatchDiffBytes {
		return out, patchDiffTooLarge(patchDiffInvalid("diff_too_large"))
	}
	if bytes.IndexByte(diff, 0) >= 0 {
		return out, patchDiffInvalid("nul_byte")
	}
	if !utf8.Valid(diff) {
		return out, patchDiffInvalid("invalid_utf8")
	}
	text := string(diff)
	// Reject binary patch markers even when they look like text.
	for _, line := range splitPatchLines(text) {
		if line == "GIT binary patch" || strings.HasPrefix(line, "Binary files ") ||
			strings.HasPrefix(line, "literal ") || strings.HasPrefix(line, "delta ") {
			// "literal "/"delta " lines only appear inside GIT binary patches;
			// reject them only when a GIT binary marker was seen.
			if line == "GIT binary patch" || strings.HasPrefix(line, "Binary files ") {
				return out, patchDiffInvalid("binary_patch")
			}
		}
	}
	if strings.Contains(text, "\nGIT binary patch") || strings.HasPrefix(text, "GIT binary patch") {
		return out, patchDiffInvalid("binary_patch")
	}
	lines := splitPatchLines(text)
	if len(lines) > MaxPatchDiffLines {
		return out, patchDiffTooLarge(patchDiffInvalid("too_many_lines"))
	}
	fileSet := map[string]struct{}{}
	addFile := func(p string) {
		if p == "" || p == "/dev/null" {
			return
		}
		if _, ok := fileSet[p]; ok {
			return
		}
		fileSet[p] = struct{}{}
		out.files = append(out.files, p)
	}
	const (
		kindContext byte = ' '
		kindRemoved byte = '-'
		kindAdded   byte = '+'
	)
	var curHunk *parsedHunk
	remOld, remNew := 0, 0
	sawHunkHeader := false
	var currentFile string
	var oldHeaderPath string
	var sawFileHeaders bool

	for i := 0; i < len(lines); i++ {
		line := strings.TrimSuffix(lines[i], "\r")
		if remOld > 0 || remNew > 0 {
			if line == "" {
				return out, patchDiffInvalid("malformed_hunk")
			}
			prefix := line[0]
			content := line[1:]
			switch prefix {
			case ' ':
				if remOld <= 0 || remNew <= 0 {
					return out, patchDiffInvalid("hunk_count_mismatch")
				}
				curHunk.lines = append(curHunk.lines, parsedDiffLine{kind: kindContext, content: content})
				remOld--
				remNew--
			case '-':
				if remOld <= 0 {
					return out, patchDiffInvalid("hunk_count_mismatch")
				}
				curHunk.lines = append(curHunk.lines, parsedDiffLine{kind: kindRemoved, content: content})
				remOld--
			case '+':
				if remNew <= 0 {
					return out, patchDiffInvalid("hunk_count_mismatch")
				}
				curHunk.lines = append(curHunk.lines, parsedDiffLine{kind: kindAdded, content: content})
				remNew--
			case '\\':
				// "\ No newline at end of file" marker consumes no counts.
			default:
				return out, patchDiffInvalid("malformed_hunk")
			}
			if remOld == 0 && remNew == 0 {
				curHunk = nil
			}
			continue
		}

		switch {
		case line == "":
			return out, patchDiffInvalid("unexpected_blank_line")
		case strings.HasPrefix(line, "diff --git "):
			if _, _, err := parseGitDiffPaths(strings.TrimPrefix(line, "diff --git ")); err != nil {
				return out, err
			}
			currentFile = ""
			oldHeaderPath = ""
		case strings.HasPrefix(line, "index "),
			strings.HasPrefix(line, "old mode "),
			strings.HasPrefix(line, "new mode "),
			strings.HasPrefix(line, "deleted file mode "),
			strings.HasPrefix(line, "new file mode "),
			strings.HasPrefix(line, "similarity index "),
			strings.HasPrefix(line, "dissimilarity index "),
			strings.HasPrefix(line, "rename from "),
			strings.HasPrefix(line, "rename to "),
			strings.HasPrefix(line, "copy from "),
			strings.HasPrefix(line, "copy to "):
			if strings.HasPrefix(line, "rename ") || strings.HasPrefix(line, "copy ") {
				field := strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(line, "rename from "), "rename to "), "copy from "), "copy to ")
				if _, err := validateDiffPath(strings.TrimSpace(field), false); err != nil {
					return out, err
				}
			}
		case strings.HasPrefix(line, "--- "):
			p, err := parseFileHeaderPath(strings.TrimPrefix(line, "--- "))
			if err != nil {
				return out, err
			}
			oldHeaderPath = p
			if p != "/dev/null" {
				addFile(p)
				currentFile = p
			}
			sawFileHeaders = true
		case strings.HasPrefix(line, "+++ "):
			p, err := parseFileHeaderPath(strings.TrimPrefix(line, "+++ "))
			if err != nil {
				return out, err
			}
			if p == "/dev/null" {
				p = oldHeaderPath
			}
			if p != "" && p != "/dev/null" {
				addFile(p)
				currentFile = p
			}
			if currentFile == "" {
				return out, patchDiffInvalid("missing_file_path")
			}
			sawFileHeaders = true
		case strings.HasPrefix(line, "\\"):
			// "\ No newline at end of file" may trail a hunk after counts are
			// exhausted; it never carries content.
			if !sawHunkHeader {
				return out, patchDiffInvalid("unexpected_marker")
			}
		case strings.HasPrefix(line, "@@"):
			m := patchHunkRE.FindStringSubmatch(line)
			if len(m) == 0 {
				return out, patchDiffInvalid("invalid_hunk_header")
			}
			if currentFile == "" || !sawFileHeaders {
				return out, patchDiffInvalid("hunk_without_file")
			}
			parseCount := func(s string) (int, error) {
				if s == "" {
					return 1, nil
				}
				n, err := strconv.Atoi(s)
				if err != nil || n < 0 {
					return 0, ErrPatchDiffRejected
				}
				return n, nil
			}
			oldStart, err := strconv.Atoi(m[1])
			if err != nil || oldStart < 0 {
				return out, patchDiffInvalid("invalid_hunk_header")
			}
			oldCount, err := parseCount(m[2])
			if err != nil {
				return out, patchDiffInvalid("invalid_hunk_header")
			}
			newStart, err := strconv.Atoi(m[3])
			if err != nil || newStart < 0 {
				return out, patchDiffInvalid("invalid_hunk_header")
			}
			newCount, err := parseCount(m[4])
			if err != nil {
				return out, patchDiffInvalid("invalid_hunk_header")
			}
			out.hunks = append(out.hunks, parsedHunk{
				oldStart: oldStart, oldCount: oldCount,
				newStart: newStart, newCount: newCount,
				section: strings.TrimSpace(m[5]),
				file:    currentFile,
			})
			curHunk = &out.hunks[len(out.hunks)-1]
			remOld, remNew = oldCount, newCount
			sawHunkHeader = true
		default:
			return out, patchDiffInvalid("unexpected_line")
		}
	}
	if remOld > 0 || remNew > 0 || curHunk != nil {
		return out, patchDiffInvalid("truncated_hunk")
	}
	if !sawHunkHeader || len(out.hunks) == 0 {
		return out, patchDiffInvalid("missing_hunk")
	}
	if len(out.files) == 0 || !sawFileHeaders {
		return out, patchDiffInvalid("missing_file_headers")
	}
	return out, nil
}

func splitPatchLines(text string) []string {
	lines := strings.Split(text, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// ValidateUnifiedDiff validates a bounded unified diff and rejects binary,
// NUL, unsafe paths, missing hunks and malformed hunks.
func ValidateUnifiedDiff(diff []byte) error {
	_, err := parseUnifiedDiff(diff)
	return err
}

// ExtractPatchSignature parses a unified diff into deterministic normalized
// removed/added lines, touched functions and pattern tokens.
func ExtractPatchSignature(diff []byte) (PatchSignature, error) {
	parsed, err := parseUnifiedDiff(diff)
	if err != nil {
		return PatchSignature{}, err
	}
	sig := PatchSignature{
		Files:            append([]string(nil), parsed.files...),
		RemovedLines:     []string{},
		AddedLines:       []string{},
		TouchedFunctions: []string{},
		PatternTokens:    []string{},
	}
	sort.Strings(sig.Files)
	if m := patchCVEAnyRE.FindString(string(diff)); m != "" {
		sig.CVEID = strings.ToUpper(m)
	}
	tokenSet := map[string]struct{}{}
	funcSet := map[string]struct{}{}
	touched := []string{}
	addFunc := func(name string) {
		if name == "" {
			return
		}
		if _, ok := funcSet[name]; ok {
			return
		}
		funcSet[name] = struct{}{}
		touched = append(touched, name)
	}
	for _, h := range parsed.hunks {
		currentFunc := functionNameFromLine(h.section)
		for _, line := range h.lines {
			switch line.kind {
			case ' ':
				if name := functionNameFromLine(line.content); name != "" {
					currentFunc = name
				}
			case '-', '+':
				norm := normalizePatchLine(line.content)
				if norm != "" {
					if line.kind == '-' {
						sig.RemovedLines = append(sig.RemovedLines, norm)
					} else {
						sig.AddedLines = append(sig.AddedLines, norm)
					}
				}
				if currentFunc != "" {
					addFunc(currentFunc)
				}
				if line.kind == '-' {
					for _, tok := range patchLineTokens(line.content) {
						tokenSet[tok] = struct{}{}
					}
				}
			}
		}
	}
	if len(touched) > 0 {
		sig.TouchedFunctions = touched
	}
	for tok := range tokenSet {
		sig.PatternTokens = append(sig.PatternTokens, tok)
	}
	sort.Strings(sig.PatternTokens)
	return sig, nil
}

func validatePatchProvenance(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%w: provenance_required", ErrPatchInvalid)
	}
	if len(trimmed) > MaxPatchProvenanceBytes {
		return "", fmt.Errorf("%w: provenance_too_large", ErrPatchInvalid)
	}
	if !utf8.ValidString(trimmed) {
		return "", fmt.Errorf("%w: provenance_invalid", ErrPatchInvalid)
	}
	for _, r := range trimmed {
		if r == 0 || r == 0x7f || (r < 0x20 && r != '\t' && r != '\n' && r != '\r') {
			return "", fmt.Errorf("%w: provenance_invalid", ErrPatchInvalid)
		}
	}
	switch trimmed[0] {
	case '{':
		var obj map[string]any
		if err := json.Unmarshal([]byte(trimmed), &obj); err != nil || obj == nil {
			return "", fmt.Errorf("%w: provenance_invalid", ErrPatchInvalid)
		}
	case '[':
		return "", fmt.Errorf("%w: provenance_invalid", ErrPatchInvalid)
	case '"':
		var s string
		if err := json.Unmarshal([]byte(trimmed), &s); err != nil || strings.TrimSpace(s) == "" {
			return "", fmt.Errorf("%w: provenance_invalid", ErrPatchInvalid)
		}
	default:
		if json.Valid([]byte(trimmed)) {
			return "", fmt.Errorf("%w: provenance_invalid", ErrPatchInvalid)
		}
		// A non-empty plain string is an accepted provenance form.
	}
	return trimmed, nil
}

func isMetadataHost(host string) bool {
	lower := strings.Trim(strings.ToLower(host), "[]")
	switch lower {
	case "metadata.google.internal", "metadata.goog", "metadata",
		"instance-data", "metadata.azure.com", "metadata.aws.internal":
		return true
	}
	if strings.HasSuffix(lower, ".metadata.google.internal") {
		return true
	}
	if ip := net.ParseIP(lower); ip != nil {
		metaIPs := []string{
			"169.254.169.254", "169.254.170.2", "100.100.100.200",
			"168.63.129.16", "192.0.0.192", "fd00:ec2::254",
		}
		for _, raw := range metaIPs {
			if meta := net.ParseIP(raw); meta != nil && meta.Equal(ip) {
				return true
			}
		}
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
			ip.IsUnspecified() || ip.IsMulticast() {
			return true
		}
	}
	return false
}

func validatePatchRepoURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if len(raw) > maxPatchURLLen || strings.ContainsAny(raw, "\x00\r\n\t") {
		return "", fmt.Errorf("%w: url_invalid", ErrPatchInvalid)
	}
	if !utf8.ValidString(raw) {
		return "", fmt.Errorf("%w: url_invalid", ErrPatchInvalid)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.Host == "" || u.Hostname() == "" || u.User != nil {
		return "", fmt.Errorf("%w: url_invalid", ErrPatchInvalid)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("%w: url_invalid", ErrPatchInvalid)
	}
	if strings.Contains(u.Host, "@") {
		return "", fmt.Errorf("%w: url_invalid", ErrPatchInvalid)
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("%w: url_invalid", ErrPatchInvalid)
		}
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") || isMetadataHost(host) {
		return "", fmt.Errorf("%w: url_invalid", ErrPatchInvalid)
	}
	return raw, nil
}

func cleanPatchField(field, raw string, maxRunes int) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if !utf8.ValidString(trimmed) {
		return "", fmt.Errorf("%w: %s_invalid", ErrPatchInvalid, field)
	}
	for _, r := range trimmed {
		if r == 0 || r == 0x7f || unicode.IsControl(r) {
			return "", fmt.Errorf("%w: %s_invalid", ErrPatchInvalid, field)
		}
	}
	if utf8.RuneCountInString(trimmed) > maxRunes {
		return "", fmt.Errorf("%w: %s_too_long", ErrPatchInvalid, field)
	}
	return trimmed, nil
}

func sanitizePatchDiffText(s string) string {
	s = strings.ToValidUTF8(s, " ")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteRune(r)
			continue
		}
		if r == 0 || r == 0x7f || unicode.IsControl(r) {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func (s *PatchService) redactDiff(diff []byte) []byte {
	redacted := redactSourceText(string(diff), "patch.diff", s.redactor())
	return []byte(sanitizePatchDiffText(redacted))
}

func countPatchDiffLines(diff []byte) int {
	if len(diff) == 0 {
		return 0
	}
	n := bytes.Count(diff, []byte("\n"))
	if diff[len(diff)-1] != '\n' {
		n++
	}
	return n
}

// ImportPatch imports a patch record; duplicate diff hashes return the
// existing record idempotently.
func (s *PatchService) ImportPatch(ctx context.Context, imp PatchImport) (*domain.PatchRecord, error) {
	rec, _, err := s.ImportPatchIfNew(ctx, imp)
	return rec, err
}

// ImportPatchIfNew imports a patch record and reports whether a new row was
// created. Duplicate DiffSHA256 imports return the existing record.
func (s *PatchService) ImportPatchIfNew(ctx context.Context, imp PatchImport) (*domain.PatchRecord, bool, error) {
	if err := s.configured(); err != nil {
		return nil, false, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	now := s.nowUTC()

	var err error
	if imp.CVEID, err = cleanPatchField("cve_id", imp.CVEID, maxPatchCVEIDRunes); err != nil {
		return nil, false, err
	}
	if imp.CVEID != "" {
		if !patchCVEIDRE.MatchString(imp.CVEID) {
			return nil, false, fmt.Errorf("%w: cve_id_invalid", ErrPatchInvalid)
		}
		imp.CVEID = strings.ToUpper(imp.CVEID)
	}
	if imp.Source, err = cleanPatchField("source", imp.Source, maxPatchSourceRunes); err != nil {
		return nil, false, err
	}
	if imp.Title, err = cleanPatchField("title", imp.Title, maxPatchTitleRunes); err != nil {
		return nil, false, err
	}
	if imp.License, err = cleanPatchField("license", imp.License, maxPatchLicenseRunes); err != nil {
		return nil, false, err
	}
	if imp.License == "" {
		return nil, false, fmt.Errorf("%w: license_required", ErrPatchInvalid)
	}
	if imp.LicenseNote, err = cleanPatchField("license_note", imp.LicenseNote, maxPatchLicenseNote); err != nil {
		return nil, false, err
	}
	if imp.PatchRef, err = cleanPatchField("patch_ref", imp.PatchRef, maxPatchRefRunes); err != nil {
		return nil, false, err
	}
	if imp.RepoURL, err = validatePatchRepoURL(imp.RepoURL); err != nil {
		return nil, false, err
	}
	provenance, err := validatePatchProvenance(imp.ProvenanceJSON)
	if err != nil {
		return nil, false, err
	}
	// Provenance is untrusted metadata: apply key-aware redaction (including
	// exact registered secrets and nested JSON strings) before persistence.
	redactor := s.redactor()
	provenance, err = vault.RedactJSONStrict(provenance, redactor)
	if err != nil {
		return nil, false, fmt.Errorf("%w: provenance_invalid", ErrPatchInvalid)
	}
	if len(provenance) > MaxPatchProvenanceBytes {
		return nil, false, fmt.Errorf("%w: provenance_too_large", ErrPatchInvalid)
	}
	imp.Source = strings.TrimSpace(redactor.RedactString(imp.Source))
	imp.Title = strings.TrimSpace(redactor.RedactString(imp.Title))
	imp.LicenseNote = strings.TrimSpace(redactor.RedactString(imp.LicenseNote))
	imp.PatchRef = strings.TrimSpace(redactor.RedactString(imp.PatchRef))
	imp.RepoURL = strings.TrimSpace(redactor.RedactString(imp.RepoURL))
	trust := strings.TrimSpace(imp.Trust)
	if trust == "" {
		trust = DefaultPatchImportTrust
	}
	trustEnum := domain.PatchTrust(trust)
	if !trustEnum.Valid() {
		return nil, false, fmt.Errorf("%w: trust_invalid", ErrPatchInvalid)
	}

	diff := imp.Diff
	if len(diff) == 0 {
		if strings.TrimSpace(imp.DiffArtifactID) == "" {
			return nil, false, patchDiffInvalid("empty_diff")
		}
		data, rec, rerr := s.Artifacts.Read(ctx, strings.TrimSpace(imp.DiffArtifactID), MaxPatchDiffBytes+1)
		if rerr != nil || rec == nil {
			return nil, false, fmt.Errorf("%w: diff_artifact_unavailable", ErrPatchInvalid)
		}
		if len(data) > MaxPatchDiffBytes || rec.Size > MaxPatchDiffBytes {
			return nil, false, patchDiffTooLarge(patchDiffInvalid("diff_too_large"))
		}
		diff = data
	}
	if len(diff) > MaxPatchDiffBytes {
		return nil, false, patchDiffTooLarge(patchDiffInvalid("diff_too_large"))
	}
	if countPatchDiffLines(diff) > MaxPatchDiffLines {
		return nil, false, patchDiffTooLarge(patchDiffInvalid("too_many_lines"))
	}
	if _, err := parseUnifiedDiff(diff); err != nil {
		return nil, false, err
	}

	redacted := s.redactDiff(diff)
	if len(redacted) > MaxPatchDiffBytes {
		return nil, false, patchDiffTooLarge(patchDiffInvalid("diff_too_large"))
	}
	sum := sha256.Sum256(redacted)
	diffSHA := hex.EncodeToString(sum[:])

	art, err := s.Artifacts.PutOrReuse(ctx, "", patchDiffArtifactProv, domain.ArtifactUntrusted, "text/plain", redacted)
	if err != nil {
		return nil, false, fmt.Errorf("research: store patch diff artifact: %w", err)
	}
	rec := domain.PatchRecord{
		ID:             uuid.NewString(),
		CVEID:          imp.CVEID,
		Source:         imp.Source,
		Title:          imp.Title,
		RepoURL:        imp.RepoURL,
		License:        imp.License,
		LicenseNote:    imp.LicenseNote,
		Trust:          trustEnum,
		PatchRef:       imp.PatchRef,
		DiffSHA256:     diffSHA,
		DiffArtifactID: art.ID,
		ProvenanceJSON: provenance,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	stored, created, err := s.Store.ImportPatchIfNew(ctx, rec)
	if err != nil {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, _ = s.Artifacts.DeleteIfUnreferenced(cleanupCtx, art.ID)
		cancel()
		return nil, false, err
	}
	return &stored, created, nil
}

// FindPatchByCVE returns the most recently updated patch for a CVE without any
// external fetch.
func (s *PatchService) FindPatchByCVE(ctx context.Context, cveID string) (*domain.PatchRecord, error) {
	if s == nil || s.Store == nil {
		return nil, ErrQueryNotConfigured
	}
	return s.Store.FindPatchByCVE(ctx, cveID)
}

// SearchPatchesFTS searches kb_patches_fts with a sanitized query.
func (s *PatchService) SearchPatchesFTS(ctx context.Context, query string, limit int) ([]domain.PatchSearchHit, error) {
	if s == nil || s.Store == nil {
		return nil, ErrQueryNotConfigured
	}
	return s.Store.SearchPatchesFTS(ctx, query, limit)
}
