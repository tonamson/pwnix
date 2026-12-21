package poc

import (
	"bytes"
	"encoding/json"
	"html"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"pwnix/internal/vault"
)

// residual_detector.go implements an independent, deliberately
// over-approximate residual leak detector. It intentionally shares no
// matching/scanner code with redact.go/credential_scanner.go: it normalizes
// views (Unicode controls/format/invalid UTF-8), recursively decodes JSON and
// escaped/HTML layers within a work budget, then flags credential keywords,
// assignments, placeholder suffixes and credential-looking JSON keys/values.
// False positives are acceptable; fail-closed behavior is preferred.

const (
	maxResidualDetectorDepth = 64
	maxResidualDetectorViews = 2048
)

var detectorCredentialKeywords = []string{
	"authorization", "proxyauthorization", "cookie", "setcookie",
	"password", "passwd", "passphrase", "pwd", "pass", "pin",
	"secret", "clientsecret", "apisecret", "secretkey", "secretaccesskey",
	"awssecretaccesskey", "apikey", "xapikey", "accesskey", "accesskeyid",
	"awsaccesskeyid", "privatekey", "sshkey", "certificate", "token",
	"accesstoken", "refreshtoken", "idtoken", "authtoken",
	"authorizationcode", "bearer", "jwt", "auth", "credential",
	"credentials", "mnemonic", "mnemonicphrase", "seed", "seedphrase",
	"wif", "xprv", "xpriv", "session", "sessionid", "sessiontoken",
}

// detectorSafeKeys preserves explicit metadata allowlist keys only.
var detectorSafeKeys = map[string]bool{
	"oauth": true, "secretary": true, "credentialid": true, "secretname": true,
	"passing": true, "tokenscopehash": true, "keyfingerprint": true,
	"publickey": true, "keyid": true, "tokentype": true, "passwordpolicy": true,
}

var detectorSchemeWords = map[string]bool{
	"basic": true, "bearer": true, "digest": true, "negotiate": true,
	"ntlm": true, "token": true, "oauth": true, "jwt": true, "bot": true,
	"scheme": true, "aws4-hmac-sha256": true,
}

var (
	detectorPrivateKeyRe = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)
	detectorTokenRes     = []*regexp.Regexp{
		regexp.MustCompile(`sk-[A-Za-z0-9_-]{8,}`),
		regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
		regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}`),
		regexp.MustCompile(`github_pat_[A-Za-z0-9_]{20,}`),
		regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`),
		regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`),
	}
	detectorEmailRe = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	detectorPhoneRe = regexp.MustCompile(`(?:\+?\d{1,3}[ .-])?(?:\(\d{3}\)[ .-]?|\d{3}[ .-])\d{3}[ .-]\d{4}`)
)

type residualDetector struct {
	redactor  *vault.Redactor
	opts      SanitizeOptions
	budget    int64
	seen      map[string]bool
	findings  []string
	findingEl map[string]bool
	queue     []residualDetectorView
	head      int
}

type residualDetectorView struct {
	text  string
	depth int
}

// DetectResidualCredentialLeak reports whether the independent residual
// detector considers data suspicious. It is intentionally conservative and
// may report false positives.
func DetectResidualCredentialLeak(data []byte, redactor *vault.Redactor, opts SanitizeOptions) bool {
	return len(ScanCredentialResidual(data, redactor, opts)) > 0
}

// ScanCredentialResidual returns deterministic finding labels for suspicious
// residual content. An empty slice means clean under the detector's
// over-approximate model. Budget/depth exhaustion returns a finding so callers
// fail closed.
func ScanCredentialResidual(data []byte, redactor *vault.Redactor, opts SanitizeOptions) []string {
	if len(data) == 0 {
		return nil
	}
	if len(data) > MaxSanitizeInputBytes {
		return []string{"input_size_limit"}
	}
	budget := int64(len(data))*16 + (1 << 20)
	if budget > 64<<20 {
		budget = 64 << 20
	}
	d := &residualDetector{
		redactor: redactor, opts: opts, budget: budget,
		seen: map[string]bool{}, findingEl: map[string]bool{},
	}
	d.enqueue(string(data), 0)
	d.run()
	return d.findings
}

func (d *residualDetector) addFinding(kind string) {
	if d.findingEl[kind] {
		return
	}
	d.findingEl[kind] = true
	d.findings = append(d.findings, kind)
}

func (d *residualDetector) done() bool { return len(d.findings) > 0 }

func (d *residualDetector) charge(n int) bool {
	if n < 0 {
		n = 0
	}
	d.budget -= int64(n)
	if d.budget < 0 {
		d.addFinding("work_budget_exceeded")
		return false
	}
	return true
}

func (d *residualDetector) enqueue(text string, depth int) {
	if d.done() || text == "" {
		return
	}
	if depth > maxResidualDetectorDepth {
		d.addFinding("escape_depth_exceeded")
		return
	}
	if len(d.seen) >= maxResidualDetectorViews {
		d.addFinding("view_budget_exceeded")
		return
	}
	if d.seen[text] {
		return
	}
	if !d.charge(len(text)) {
		return
	}
	d.seen[text] = true
	d.queue = append(d.queue, residualDetectorView{text: text, depth: depth})
}

func (d *residualDetector) run() {
	for d.head < len(d.queue) && !d.done() {
		v := d.queue[d.head]
		d.head++
		if v.text == "" {
			continue
		}
		clean := detectorClean(v.text)
		if d.redactor != nil {
			if d.redactor.RedactString(v.text) != v.text || d.redactor.RedactString(clean) != clean {
				d.addFinding("vault_secret")
				return
			}
		}
		if detectorTokenPatternHit(clean) {
			d.addFinding("token_pattern")
			return
		}
		if d.opts.RedactPII && detectorPIIHit(clean) {
			d.addFinding("pii_pattern")
			return
		}
		if detectorPlaceholderSuffixHit(clean) {
			d.addFinding("placeholder_suffix")
			return
		}
		handledJSON := false
		if strings.ContainsAny(clean, ":=") || detectorContainsPlaceholder(clean) {
			scanView := clean
			if strings.Contains(clean, "<") && strings.Contains(clean, ">") {
				scanView = detectorHTMLSplit(clean)
			}
			if handled := d.scanJSONDocument(scanView, v.depth); handled {
				handledJSON = true
			} else {
				d.scanPlainText(scanView, v.depth)
			}
		}
		if d.done() {
			return
		}
		if unescaped := html.UnescapeString(clean); unescaped != clean {
			d.enqueue(unescaped, v.depth+1)
		}
		if decoded, ok := detectorDecodeEscapedLayer(clean); ok {
			d.enqueue(decoded, v.depth+1)
		}
		if !handledJSON {
			if unescaped, ok := detectorUnescapeLayer(clean); ok {
				d.enqueue(unescaped, v.depth+1)
			}
		}
	}
}

// detectorClean normalizes a view to valid UTF-8 while collapsing C0/C1
// controls, format chars, U+FFFD and invalid bytes. It preserves line breaks
// so value/continuation checks can use record boundaries.
func detectorClean(s string) string {
	if s == "" {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	changed := false
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			changed = true
			i++
			continue
		}
		i += size
		if r == utf8.RuneError || r == 0xFEFF || unicode.Is(unicode.Cf, r) {
			changed = true
			continue
		}
		if r == '\r' {
			if i < len(s) && s[i] == '\n' {
				i++
			}
			b.WriteByte('\n')
			changed = true
			continue
		}
		if r == '\n' {
			b.WriteByte('\n')
			continue
		}
		if r == '\f' {
			b.WriteByte('\n')
			changed = true
			continue
		}
		if r == '\t' || r == '\v' || unicode.IsSpace(r) {
			b.WriteByte(' ')
			if r != ' ' {
				changed = true
			}
			continue
		}
		if unicode.IsControl(r) {
			changed = true
			continue
		}
		b.WriteRune(r)
	}
	if !changed {
		return s
	}
	return b.String()
}

func detectorPlaceholderLenAt(s string, pos int) (int, bool) {
	if pos < 0 || pos >= len(s) || s[pos] != '[' {
		return 0, false
	}
	const secretMarker = "[REDACTED_SECRET]"
	const marker = "[REDACTED]"
	if pos+len(secretMarker) <= len(s) && strings.EqualFold(s[pos:pos+len(secretMarker)], secretMarker) {
		return len(secretMarker), true
	}
	if pos+len(marker) <= len(s) && strings.EqualFold(s[pos:pos+len(marker)], marker) {
		return len(marker), true
	}
	return 0, false
}

func detectorContainsPlaceholder(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '[' {
			continue
		}
		if _, ok := detectorPlaceholderLenAt(s, i); ok {
			return true
		}
	}
	return false
}

func detectorContainsAlnum(s string) bool {
	for i := 0; i < len(s); {
		if s[i] == '[' {
			if n, ok := detectorPlaceholderLenAt(s, i); ok {
				i += n
				continue
			}
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			i++
			continue
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return true
		}
		i += size
	}
	return false
}

func detectorOnlyPlaceholdersAndSchemes(s string) bool {
	for i := 0; i < len(s); {
		if s[i] == '[' {
			if n, ok := detectorPlaceholderLenAt(s, i); ok {
				i += n
				continue
			}
		}
		b := s[i]
		if b < 0x80 {
			if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') {
				start := i
				for i < len(s) && s[i] < 0x80 && ((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= '0' && s[i] <= '9')) {
					i++
				}
				if !detectorSchemeWords[strings.ToLower(s[start:i])] {
					return false
				}
				continue
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			i++
			continue
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			start := i
			i += size
			for i < len(s) {
				r2, s2 := utf8.DecodeRuneInString(s[i:])
				if r2 == utf8.RuneError && s2 == 1 {
					i++
					continue
				}
				if unicode.IsLetter(r2) || unicode.IsDigit(r2) {
					i += s2
					continue
				}
				break
			}
			if !detectorSchemeWords[strings.ToLower(s[start:i])] {
				return false
			}
			continue
		}
		i += size
	}
	return true
}

// detectorValueSafe allows an empty/placeholder-only credential value (with
// optional known auth scheme words alongside placeholders). Any live
// alphanumeric token is treated as a residual leak.
func detectorValueSafe(value string) bool {
	if !detectorContainsPlaceholder(value) {
		return !detectorContainsAlnum(value)
	}
	return detectorOnlyPlaceholdersAndSchemes(value)
}

func detectorPlaceholderSuffixHit(clean string) bool {
	for i := 0; i < len(clean); i++ {
		if clean[i] != '[' {
			continue
		}
		n, ok := detectorPlaceholderLenAt(clean, i)
		if !ok {
			continue
		}
		// Markers embedded in a key token (e.g. password[REDACTED]evil) are
		// handled by key/value detection; only inspect free-standing markers.
		embedded := false
		if i > 0 {
			prev, _ := utf8.DecodeLastRuneInString(clean[:i])
			embedded = unicode.IsLetter(prev) || unicode.IsDigit(prev)
		}
		j := i + n
		for j < len(clean) && clean[j] == '\\' {
			j++
		}
		if !embedded && j < len(clean) {
			r, size := utf8.DecodeRuneInString(clean[j:])
			if !(r == utf8.RuneError && size == 1) && (unicode.IsLetter(r) || unicode.IsDigit(r)) {
				return true
			}
		}
		i += n - 1
	}
	return false
}

func detectorTokenPatternHit(clean string) bool {
	if detectorPrivateKeyRe.MatchString(clean) {
		return true
	}
	lower := strings.ToLower(clean)
	if !strings.Contains(lower, "sk-") && !strings.Contains(lower, "akia") &&
		!strings.Contains(lower, "ghp_") && !strings.Contains(lower, "gho_") &&
		!strings.Contains(lower, "ghu_") && !strings.Contains(lower, "ghs_") &&
		!strings.Contains(lower, "ghr_") && !strings.Contains(lower, "github_pat_") &&
		!strings.Contains(lower, "xox") && !strings.Contains(lower, "eyj") {
		return false
	}
	for _, re := range detectorTokenRes {
		if re.MatchString(clean) {
			return true
		}
	}
	return false
}

func detectorPIIHit(clean string) bool {
	if strings.IndexByte(clean, '@') >= 0 && detectorEmailRe.MatchString(clean) {
		return true
	}
	digits := 0
	for i := 0; i < len(clean); i++ {
		if clean[i] >= '0' && clean[i] <= '9' {
			digits++
			if digits >= 7 {
				return detectorPhoneRe.MatchString(clean)
			}
		}
	}
	return false
}

// detectorHTMLSplit replaces tag delimiters with line breaks so prose and
// attribute content are scanned as separate records instead of joining words
// across separate HTML elements.
func detectorHTMLSplit(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	changed := false
	for _, r := range s {
		if r == '<' || r == '>' {
			b.WriteByte('\n')
			changed = true
			continue
		}
		b.WriteRune(r)
	}
	if !changed {
		return s
	}
	return b.String()
}

// detectorUnescapeLayer tolerantly decodes JSON/backslash escape layers even
// when the view is not a standalone JSON string (including \uXXXX surrogate
// pairs, escaped quotes/slashes and common escapes). Recursive queueing is
// bounded by depth/work budgets.
func detectorUnescapeLayer(s string) (string, bool) {
	if !strings.ContainsRune(s, '\\') {
		return "", false
	}
	var b strings.Builder
	b.Grow(len(s))
	changed := false
	for i := 0; i < len(s); {
		if s[i] != '\\' {
			r, size := utf8.DecodeRuneInString(s[i:])
			if r == utf8.RuneError && size == 1 {
				i++
				continue
			}
			b.WriteRune(r)
			i += size
			continue
		}
		if i+1 >= len(s) {
			b.WriteByte('\\')
			i++
			continue
		}
		c := s[i+1]
		switch c {
		case 'u', 'U':
			width := 4
			if c == 'U' {
				width = 8
			}
			if i+2+width <= len(s) {
				if v, ok := detectorParseHex(s[i+2 : i+2+width]); ok {
					r := rune(v)
					next := i + 2 + width
					if r >= 0xD800 && r <= 0xDBFF && next+6 <= len(s) &&
						s[next] == '\\' && (s[next+1] == 'u' || s[next+1] == 'U') {
						if lo, ok2 := detectorParseHex(s[next+2 : next+6]); ok2 && lo >= 0xDC00 && lo <= 0xDFFF {
							r = 0x10000 + ((r - 0xD800) << 10) + (rune(lo) - 0xDC00)
							next += 6
						}
					}
					if r < 0 || r > unicode.MaxRune || (r >= 0xD800 && r <= 0xDFFF) {
						r = utf8.RuneError
					}
					b.WriteRune(r)
					i = next
					changed = true
					continue
				}
			}
			b.WriteByte(c)
			i += 2
			changed = true
			continue
		case '"', '\'', '/':
			b.WriteByte(c)
			i += 2
			changed = true
			continue
		case '\\':
			b.WriteByte('\\')
			i += 2
			changed = true
			continue
		case 'n':
			b.WriteByte('\n')
			i += 2
			changed = true
			continue
		case 'r':
			b.WriteByte('\r')
			i += 2
			changed = true
			continue
		case 't':
			b.WriteByte('\t')
			i += 2
			changed = true
			continue
		case 'b', 'f':
			b.WriteByte(' ')
			i += 2
			changed = true
			continue
		default:
			b.WriteByte(c)
			i += 2
			changed = true
			continue
		}
	}
	if !changed {
		return "", false
	}
	out := b.String()
	if out == s {
		return "", false
	}
	return out, true
}

func detectorParseHex(s string) (uint64, bool) {
	if s == "" {
		return 0, false
	}
	var v uint64
	for i := 0; i < len(s); i++ {
		c := s[i]
		v <<= 4
		switch {
		case c >= '0' && c <= '9':
			v |= uint64(c - '0')
		case c >= 'a' && c <= 'f':
			v |= uint64(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v |= uint64(c-'A') + 10
		default:
			return 0, false
		}
	}
	return v, true
}

func detectorDecodeJSON(data []byte) (any, bool) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, false
	}
	return v, true
}

func detectorDecodeEscapedLayer(text string) (string, bool) {
	if !strings.Contains(text, "\\") {
		return "", false
	}
	wrapped := make([]byte, 0, len(text)+2)
	wrapped = append(wrapped, '"')
	wrapped = append(wrapped, text...)
	wrapped = append(wrapped, '"')
	var decoded string
	if err := json.Unmarshal(wrapped, &decoded); err != nil {
		return "", false
	}
	if decoded == "" || decoded == text {
		return "", false
	}
	return decoded, true
}

func detectorCompactKey(s string) string {
	clean := detectorClean(s)
	var b strings.Builder
	for i := 0; i < len(clean); {
		if clean[i] == '[' {
			if n, ok := detectorPlaceholderLenAt(clean, i); ok {
				i += n
				continue
			}
		}
		ch := clean[i]
		if ch < 0x80 {
			if ch >= 'A' && ch <= 'Z' {
				b.WriteByte(ch + ('a' - 'A'))
			} else if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') {
				b.WriteByte(ch)
			}
			i++
			continue
		}
		_, size := utf8.DecodeRuneInString(clean[i:])
		if size == 0 {
			size = 1
		}
		i += size
	}
	return b.String()
}

func detectorKeyHasCredential(compact string) bool {
	return detectorTokenContainsCredential(compact)
}

func detectorSafeKeyCompact(compact string) bool {
	return detectorSafeKeys[compact]
}

func detectorSafeKeySegment(compact, originalSegment string) bool {
	if detectorSafeKeyCompact(compact) {
		return true
	}
	// Last whitespace-delimited word in the original segment may be the key
	// when earlier segments on the same line belong to a previous assignment.
	end := len(originalSegment)
	for end > 0 && (originalSegment[end-1] == ' ' || originalSegment[end-1] == '\t' || originalSegment[end-1] == '\n') {
		end--
	}
	for end > 0 && strings.ContainsRune("\"'()[]{}", rune(originalSegment[end-1])) {
		end--
	}
	start := end
	for start > 0 {
		r, size := utf8.DecodeLastRuneInString(originalSegment[:start])
		if r == '_' || r == '-' || unicode.IsLetter(r) || unicode.IsDigit(r) {
			start -= size
			continue
		}
		break
	}
	if start < end {
		last := detectorCompactKey(originalSegment[start:end])
		if last != "" && detectorSafeKeyCompact(last) {
			return true
		}
	}
	return false
}

func detectorKeyCompactFromFlat(flat []byte) string {
	var b strings.Builder
	for _, ch := range flat {
		if ch == 0x01 {
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}

type detectorLine struct {
	start  int
	end    int
	text   string
	isJSON bool
	jsonV  any
}

func detectorSplitLines(clean string, d *residualDetector) []detectorLine {
	var lines []detectorLine
	off := 0
	for off <= len(clean) {
		end := len(clean)
		if j := strings.IndexByte(clean[off:], '\n'); j >= 0 {
			end = off + j
		}
		text := clean[off:end]
		ln := detectorLine{start: off, end: end, text: text}
		trimmed := strings.TrimSpace(text)
		if trimmed != "" && (trimmed[0] == '{' || trimmed[0] == '[') {
			if v, ok := detectorDecodeJSON([]byte(trimmed)); ok {
				ln.isJSON = true
				ln.jsonV = v
			}
		}
		lines = append(lines, ln)
		if end >= len(clean) {
			break
		}
		off = end + 1
	}
	return lines
}

func detectorLineIndex(lines []detectorLine, pos int) int {
	idx := sort.Search(len(lines), func(i int) bool { return lines[i].end >= pos })
	if idx >= len(lines) {
		return len(lines) - 1
	}
	return idx
}

func (d *residualDetector) scanJSONDocument(clean string, depth int) bool {
	trimmed := strings.TrimSpace(clean)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[' && trimmed[0] != '"') {
		return false
	}
	v, ok := detectorDecodeJSON([]byte(trimmed))
	if !ok {
		return false
	}
	d.scanJSONValue(v, depth)
	return true
}

func detectorJSONPlaceholderOnly(v any) bool {
	switch t := v.(type) {
	case string:
		trimmed := strings.TrimSpace(t)
		const secretMarker = "[REDACTED_SECRET]"
		const marker = "[REDACTED]"
		return strings.EqualFold(trimmed, secretMarker) || strings.EqualFold(trimmed, marker)
	case []any:
		for _, item := range t {
			if !detectorJSONPlaceholderOnly(item) {
				return false
			}
		}
		return true
	case map[string]any:
		for _, item := range t {
			if !detectorJSONPlaceholderOnly(item) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func detectorStringNeedsDeepScan(s string) bool {
	if s == "" {
		return false
	}
	if detectorContainsPlaceholder(s) {
		// Placeholder-only JSON values are safe; placeholder+suffix keys are
		// checked by key handling, and value suffixes end up in deep scan.
		if detectorValueSafe(s) {
			return false
		}
	}
	clean := detectorClean(s)
	if !strings.ContainsAny(clean, ":=\\{}[]\"'<>&") {
		return false
	}
	lower := strings.ToLower(clean)
	for _, kw := range detectorCredentialKeywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return detectorContainsPlaceholder(clean) || strings.Contains(clean, "\\")
}

// checkStringMaterial runs the always-on secret/token/PII checks on a decoded
// JSON string/key regardless of whether it looks structurally credential-like.
func (d *residualDetector) checkStringMaterial(s string, depth int) bool {
	if s == "" {
		return false
	}
	if !d.charge(len(s)) {
		return true
	}
	clean := detectorClean(s)
	if d.redactor != nil {
		if d.redactor.RedactString(s) != s || (clean != s && d.redactor.RedactString(clean) != clean) {
			d.addFinding("vault_secret")
			return true
		}
	}
	if detectorTokenPatternHit(clean) {
		d.addFinding("token_pattern")
		return true
	}
	if d.opts.RedactPII && detectorPIIHit(clean) {
		d.addFinding("pii_pattern")
		return true
	}
	if detectorPlaceholderSuffixHit(clean) {
		d.addFinding("placeholder_suffix")
		return true
	}
	return false
}

func (d *residualDetector) scanJSONValue(v any, depth int) {
	if d.done() {
		return
	}
	if depth > maxResidualDetectorDepth {
		d.addFinding("escape_depth_exceeded")
		return
	}
	switch t := v.(type) {
	case map[string]any:
		for key, val := range t {
			if d.done() {
				return
			}
			if d.checkStringMaterial(key, depth+1) {
				return
			}
			keyCompact := detectorCompactKey(key)
			if keyCompact != "" && detectorSafeKeyCompact(keyCompact) {
				// Allowlisted metadata key: skip key-based credential
				// redaction, but still inspect its decoded value material.
				d.scanJSONValue(val, depth+1)
				continue
			}
			if detectorKeyHasCredential(keyCompact) || isJSONSensitiveKey(key) {
				if !detectorJSONPlaceholderOnly(val) {
					d.addFinding("json_credential_key")
					return
				}
				d.scanJSONValue(val, depth+1)
				continue
			}
			d.scanJSONValue(val, depth+1)
		}
	case []any:
		for _, item := range t {
			if d.done() {
				return
			}
			d.scanJSONValue(item, depth+1)
		}
	case string:
		if d.checkStringMaterial(t, depth+1) {
			return
		}
		if detectorStringNeedsDeepScan(t) {
			d.enqueue(t, depth+1)
		}
	}
}

type detectorToken struct {
	kind    byte // 'w' word, ':' or '=' separator
	compact string
	start   int
	end     int
}

func detectorTokenize(clean string) []detectorToken {
	var tokens []detectorToken
	for i := 0; i < len(clean); {
		if clean[i] == '[' {
			if n, ok := detectorPlaceholderLenAt(clean, i); ok {
				i += n
				continue
			}
		}
		ch := clean[i]
		if ch == ':' || ch == '=' {
			tokens = append(tokens, detectorToken{kind: ch, start: i, end: i + 1})
			i++
			continue
		}
		var word bool
		if ch < 0x80 {
			word = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
				(ch >= '0' && ch <= '9') || ch == '_' || ch == '-'
		} else {
			r, _ := utf8.DecodeRuneInString(clean[i:])
			word = unicode.IsLetter(r) || unicode.IsDigit(r)
		}
		if !word {
			i++
			continue
		}
		start := i
		var b strings.Builder
		prevLowerOrDigit := false
		for i < len(clean) {
			c := clean[i]
			if c < 0x80 {
				if c == '_' || c == '-' {
					i++
					break
				}
				if c >= 'a' && c <= 'z' {
					b.WriteByte(c)
					prevLowerOrDigit = true
					i++
					continue
				}
				if c >= 'A' && c <= 'Z' {
					if b.Len() > 0 && prevLowerOrDigit {
						break
					}
					b.WriteByte(c + ('a' - 'A'))
					prevLowerOrDigit = false
					i++
					continue
				}
				if c >= '0' && c <= '9' {
					b.WriteByte(c)
					prevLowerOrDigit = true
					i++
					continue
				}
				break
			}
			r, size := utf8.DecodeRuneInString(clean[i:])
			if size == 0 {
				size = 1
			}
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				prevLowerOrDigit = unicode.IsLower(r) || unicode.IsDigit(r)
				i += size
				continue
			}
			break
		}
		if b.Len() > 0 {
			tokens = append(tokens, detectorToken{kind: 'w', compact: b.String(), start: start, end: i})
		} else if i == start {
			i++
		}
	}
	return tokens
}

func detectorTokenContainsCredential(compact string) bool {
	for _, kw := range detectorCredentialKeywords {
		if len(kw) >= 6 {
			if strings.Contains(compact, kw) {
				return true
			}
			continue
		}
		if compact == kw || strings.HasSuffix(compact, kw) {
			return true
		}
	}
	return false
}

func detectorCombinedHasCredential(combined string) bool {
	for _, kw := range detectorCredentialKeywords {
		if strings.HasSuffix(combined, kw) {
			return true
		}
		if len(kw) >= 6 && (strings.HasPrefix(combined, kw) || strings.Contains(combined, kw)) {
			return true
		}
	}
	return false
}

// detectorSplitKeywordBoundary reports whether joining left and right across
// a clause or line boundary forms a credential keyword that actually spans
// that boundary (possibly with a compound suffix such as password_hash). A
// complete credential keyword contained wholly on one side of the boundary
// (for example session before a newline or passwd before a semicolon) must
// not be joined to an unrelated next key.
func detectorSplitKeywordBoundary(left, right string) bool {
	if left == "" || right == "" {
		return false
	}
	potential := left + right
	if detectorSafeKeyCompact(potential) {
		return true
	}
	boundary := len(left)
	for _, kw := range detectorCredentialKeywords {
		if len(kw) > len(potential) {
			continue
		}
		for off := 0; off+len(kw) <= len(potential); {
			idx := strings.Index(potential[off:], kw)
			if idx < 0 {
				break
			}
			start := off + idx
			if start < boundary && start+len(kw) > boundary {
				return true
			}
			off = start + 1
		}
	}
	return false
}

func detectorLeadingSeparatorPos(line string) int {
	i := 0
	for i < len(line) {
		if line[i] == '[' {
			if n, ok := detectorPlaceholderLenAt(line, i); ok {
				i += n
				continue
			}
		}
		b := line[i]
		if b < 0x80 {
			if b == ':' || b == '=' {
				return i
			}
			if b == ' ' || b == '\t' || b == '\\' || b == '"' || b == '\'' ||
				b == '(' || b == '{' || b == '[' || b == ')' || b == ']' || b == '}' {
				i++
				continue
			}
			return -1
		}
		r, size := utf8.DecodeRuneInString(line[i:])
		if r == utf8.RuneError && size == 1 {
			i++
			continue
		}
		if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			i += size
			continue
		}
		return -1
	}
	return -1
}

func detectorTrimValueBeforeNextAssignment(value string) string {
	for i := 0; i < len(value); i++ {
		if value[i] != ',' && value[i] != ';' {
			continue
		}
		rest := value[i+1:]
		if strings.ContainsAny(rest, ":=") {
			return value[:i]
		}
	}
	return value
}

func detectorIsBareContinuationToken(trimmed string) bool {
	if len(trimmed) < 2 || strings.ContainsAny(trimmed, " \t") {
		return false
	}
	for _, r := range trimmed {
		if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
		switch r {
		case '"', '\'', '[', ']', '{', '}', '(', ')', '<', '>', ':', ',', ';', '\\':
			return false
		}
	}
	return true
}

func (d *residualDetector) plainAssignmentHasLiveValue(clean string, sepOrig int, lines []detectorLine) bool {
	li := detectorLineIndex(lines, sepOrig)
	if li < 0 || li >= len(lines) {
		return false
	}
	line := lines[li]
	if sepOrig >= line.end {
		return false
	}
	value := detectorTrimValueBeforeNextAssignment(clean[sepOrig+1 : line.end])
	if !detectorValueSafe(value) {
		return true
	}
	for idx := li + 1; idx < len(lines) && idx-li <= 64; idx++ {
		next := lines[idx]
		trimmed := strings.TrimSpace(next.text)
		if trimmed == "" {
			break
		}
		if next.isJSON {
			break
		}
		if pos := detectorLeadingSeparatorPos(next.text); pos >= 0 {
			if !detectorValueSafe(next.text[pos+1:]) {
				return true
			}
			continue
		}
		leadIndent := len(next.text) > 0 && (next.text[0] == ' ' || next.text[0] == '\t')
		if strings.ContainsAny(trimmed, ":=") {
			break
		}
		// An unindented bare token that looks like the keyword line of a
		// following split record (next line starts with a separator) is a
		// record boundary, not a continuation value.
		if !leadIndent && detectorTokenContainsCredential(detectorCompactKey(trimmed)) && idx+1 < len(lines) &&
			detectorLeadingSeparatorPos(lines[idx+1].text) >= 0 {
			break
		}
		if leadIndent {
			if !detectorValueSafe(next.text) {
				return true
			}
			continue
		}
		if detectorIsBareContinuationToken(trimmed) {
			if !detectorValueSafe(trimmed) {
				return true
			}
			continue
		}
		break
	}
	return false
}

func (d *residualDetector) scanPlainText(clean string, depth int) {
	lines := detectorSplitLines(clean, d)
	for _, ln := range lines {
		if d.done() {
			return
		}
		if ln.isJSON {
			d.scanJSONValue(ln.jsonV, depth+1)
			continue
		}
		if decoded, ok := detectorDecodeEscapedLayer(strings.TrimSpace(ln.text)); ok {
			d.enqueue(decoded, depth+1)
		}
	}
	if d.done() {
		return
	}
	tokens := detectorTokenize(clean)
	for si, tok := range tokens {
		if tok.kind != ':' && tok.kind != '=' {
			continue
		}
		sepOrig := tok.start
		li := detectorLineIndex(lines, sepOrig)
		if li >= 0 && li < len(lines) && lines[li].isJSON {
			continue
		}
		if si == 0 || tokens[si-1].kind != 'w' {
			continue
		}
		var cand []detectorToken
		combined := ""
		nextStart := -1
		for k := si - 1; k >= 0 && tokens[k].kind == 'w'; k-- {
			potential := tokens[k].compact + combined
			if nextStart >= 0 {
				gap := clean[tokens[k].end:nextStart]
				if (strings.ContainsAny(gap, ";,") || strings.Contains(gap, "\n")) &&
					!detectorSplitKeywordBoundary(tokens[k].compact, combined) {
					break
				}
			}
			cand = append(cand, tokens[k])
			combined = potential
			nextStart = tokens[k].start
			if len(combined) > 64 {
				combined = combined[len(combined)-64:]
				break
			}
		}
		if detectorSafeKeyCompact(tokens[si-1].compact) || detectorSafeKeyCompact(combined) {
			continue
		}
		matched := detectorTokenContainsCredential(tokens[si-1].compact) ||
			detectorCombinedHasCredential(combined)
		if !matched {
			acc := 0
			for _, tk := range cand {
				acc += len(tk.compact)
				if acc > maxCredentialKeywordLen {
					break
				}
				if detectorTokenContainsCredential(tk.compact) {
					matched = true
					break
				}
			}
		}
		if !matched {
			continue
		}
		if d.plainAssignmentHasLiveValue(clean, sepOrig, lines) {
			d.addFinding("credential_assignment")
			return
		}
	}
}
