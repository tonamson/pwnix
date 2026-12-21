package poc

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// credential_scanner.go implements the single structural credential scanner
// shared by plain-text scrubbing and the residual/validator guard. It walks the
// input line by line, recognizes credential keyword tokens anywhere on a line
// (including Unicode-whitespace-obfuscated forms and compound key suffixes),
// pairs a keyword with its own separator across escaped newlines / marker
// noise, and scrubs the complete value span including quoted/multiline values
// and folded continuation lines.

const maxCredentialKeywordLen = 24

type credentialEdit struct {
	start int
	end   int
}

type credentialKeywordMatch struct {
	start  int
	end    int
	header bool
}

type credentialSeparator struct {
	pos        int
	lineStart  int
	contentEnd int
	nextLine   int
}

type credentialValueOutcome struct {
	endPos      int
	lineStart   int
	contentEnd  int
	nextLine    int
	hasTrailing bool
}

type credentialKeywordSpec struct {
	compact string
	header  bool
}

var credentialKeywordSpecsByLen = func() [maxCredentialKeywordLen + 1][]credentialKeywordSpec {
	var table [maxCredentialKeywordLen + 1][]credentialKeywordSpec
	specs := []credentialKeywordSpec{
		{"authorization", true},
		{"proxyauthorization", true},
		{"cookie", true},
		{"setcookie", true},
		{"password", false},
		{"passwd", false},
		{"passphrase", false},
		{"pwd", false},
		{"pass", false},
		{"pin", false},
		{"secret", false},
		{"clientsecret", false},
		{"apisecret", false},
		{"secretkey", false},
		{"secretaccesskey", false},
		{"awssecretaccesskey", false},
		{"apikey", false},
		{"xapikey", false},
		{"accesskey", false},
		{"accesskeyid", false},
		{"awsaccesskeyid", false},
		{"privatekey", false},
		{"sshkey", false},
		{"certificate", false},
		{"token", false},
		{"accesstoken", false},
		{"refreshtoken", false},
		{"idtoken", false},
		{"authtoken", false},
		{"authorizationcode", false},
		{"bearer", false},
		{"jwt", false},
		{"auth", false},
		{"credential", false},
		{"credentials", false},
	}
	for _, spec := range specs {
		if len(spec.compact) > maxCredentialKeywordLen {
			panic("credential keyword exceeds scanner buffer")
		}
		table[len(spec.compact)] = append(table[len(spec.compact)], spec)
	}
	return table
}()

type credentialACNode struct {
	next      [26]int
	fail      int
	out       bool
	outHeader bool
}

// credentialKeywordAC is an Aho-Corasick automaton over normalized lowercase
// compact tokens so any credential keyword substring/component is matched in
// O(1) amortized time per appended byte.
var credentialKeywordAC = func() []credentialACNode {
	nodes := make([]credentialACNode, 1)
	for i := range nodes[0].next {
		nodes[0].next[i] = -1
	}
	for _, specs := range credentialKeywordSpecsByLen {
		for _, spec := range specs {
			state := 0
			for i := 0; i < len(spec.compact); i++ {
				ci := int(spec.compact[i] - 'a')
				if ci < 0 || ci >= 26 {
					panic("credential keyword must be lowercase ASCII")
				}
				if nodes[state].next[ci] == -1 {
					nodes = append(nodes, credentialACNode{})
					next := len(nodes) - 1
					for k := range nodes[next].next {
						nodes[next].next[k] = -1
					}
					nodes[state].next[ci] = next
				}
				state = nodes[state].next[ci]
			}
			nodes[state].out = true
			nodes[state].outHeader = spec.header
		}
	}
	queue := make([]int, 0, len(nodes))
	for c := 0; c < 26; c++ {
		child := nodes[0].next[c]
		if child == -1 {
			nodes[0].next[c] = 0
		} else {
			nodes[child].fail = 0
			queue = append(queue, child)
		}
	}
	for head := 0; head < len(queue); head++ {
		v := queue[head]
		for c := 0; c < 26; c++ {
			u := nodes[v].next[c]
			if u == -1 {
				nodes[v].next[c] = nodes[nodes[v].fail].next[c]
				continue
			}
			nodes[u].fail = nodes[nodes[v].fail].next[c]
			if !nodes[u].out && nodes[nodes[u].fail].out {
				nodes[u].out = true
				nodes[u].outHeader = nodes[nodes[u].fail].outHeader
			}
			queue = append(queue, u)
		}
	}
	return nodes
}()

var credentialPhraseFirstTokens = []string{
	"authorization", "proxy", "set", "x", "api", "aws", "secret",
	"access", "client", "private", "ssh", "auth", "refresh", "id",
}

func equalASCIICompact(b []byte, s string) bool {
	if len(b) != len(s) {
		return false
	}
	for i := range b {
		if b[i] != s[i] {
			return false
		}
	}
	return true
}

func lookupCredentialKeyword(b []byte) (header bool, ok bool) {
	if len(b) == 0 || len(b) > maxCredentialKeywordLen {
		return false, false
	}
	for _, spec := range credentialKeywordSpecsByLen[len(b)] {
		if equalASCIICompact(b, spec.compact) {
			return spec.header, true
		}
	}
	return false, false
}

func isPhraseFirstToken(b []byte) bool {
	for _, s := range credentialPhraseFirstTokens {
		if equalASCIICompact(b, s) {
			return true
		}
	}
	return false
}

func asciiLower(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isASCIIUpper(b byte) bool { return b >= 'A' && b <= 'Z' }

func isASCIILower(b byte) bool { return b >= 'a' && b <= 'z' }

func isLineBreakByte(b byte) bool {
	return b == '\n' || b == '\r' || b == '\f'
}

// isInlineSpaceControlByte reports ASCII whitespace/control bytes that may
// appear as noise inside a line (but not line-break delimiters).
func isInlineSpaceControlByte(b byte) bool {
	return (b <= 0x20 || b == 0x7f) && !isLineBreakByte(b)
}

// isNoiseRune reports all ASCII/Unicode whitespace and control/format runes
// (including C0/C1 controls and U+FFFD) that may separate a credential
// keyword from its separator or split keyword fragments.
func isNoiseRune(r rune) bool {
	return r < 0x20 || r == 0x7f || r == utf8.RuneError || unicode.IsControl(r) || unicode.IsSpace(r) || unicode.Is(unicode.Cf, r)
}

func isTokenIdentByte(b byte) bool {
	return isASCIIAlpha(b) || (b >= '0' && b <= '9') || b == '_' || b == '-'
}

func isTokenStartByte(b byte) bool {
	return isTokenIdentByte(b)
}

type tokenBoundary struct {
	byteOff    int
	compactOff int
}

const (
	credentialCompactWindowSize = 64
	credentialCompactShift      = 32
)

// credentialCompactWindow keeps a bounded tail of a normalized token compact
// form plus component boundaries so even pathological megabyte-length tokens
// are scanned in O(n) with constant memory.
type credentialCompactWindow struct {
	buf          [credentialCompactWindowSize]byte
	n            int
	dropped      bool
	bounds       [64]tokenBoundary
	nb           int
	acState      int
	substrMatch  bool
	substrHeader bool
}

var safePlainCompactKeys = func() map[string]bool {
	keys := map[string]bool{}
	for key := range safePlainCredentialKeys {
		compact, _ := normalizeSensitiveKeyForms(key)
		if compact != "" {
			keys[compact] = true
		}
	}
	for key := range safeJSONMetadataKeys {
		keys[key] = true
	}
	return keys
}()

func (w *credentialCompactWindow) addBoundary(byteOff int) {
	if w.nb == len(w.bounds) {
		half := len(w.bounds) / 2
		copy(w.bounds[:], w.bounds[half:])
		w.nb = len(w.bounds) - half
	}
	w.bounds[w.nb] = tokenBoundary{byteOff: byteOff, compactOff: w.n}
	w.nb++
}

func (w *credentialCompactWindow) appendByte(b byte) {
	if w.n >= len(w.buf) {
		w.dropped = true
		copy(w.buf[:], w.buf[credentialCompactShift:])
		w.n -= credentialCompactShift
		keep := 0
		for i := 0; i < w.nb; i++ {
			off := w.bounds[i].compactOff - credentialCompactShift
			if off < 0 {
				continue
			}
			w.bounds[keep] = tokenBoundary{byteOff: w.bounds[i].byteOff, compactOff: off}
			keep++
		}
		w.nb = keep
	}
	w.buf[w.n] = b
	w.n++
	if b >= 'a' && b <= 'z' {
		w.acState = credentialKeywordAC[w.acState].next[b-'a']
		if node := credentialKeywordAC[w.acState]; node.out {
			w.substrMatch = true
			w.substrHeader = node.outHeader
		}
	} else {
		w.acState = 0
	}
}

func scanTokenEnd(s string, start, limit int) int {
	i := start
	for i < limit {
		b := s[i]
		if b < 0x80 {
			if isTokenIdentByte(b) {
				i++
				continue
			}
			break
		}
		r, size := utf8.DecodeRuneInString(s[i:limit])
		if r == utf8.RuneError && size == 1 {
			break
		}
		if unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) || unicode.IsLetter(r) || unicode.IsDigit(r) {
			i += size
			continue
		}
		break
	}
	return i
}

func normalizeShortToken(s string, start, end int, dst []byte) (int, bool) {
	n := 0
	for i := start; i < end; {
		b := s[i]
		if b < 0x80 {
			switch {
			case isASCIIAlpha(b):
				if n >= len(dst) {
					return 0, false
				}
				dst[n] = asciiLower(b)
				n++
				i++
			case b >= '0' && b <= '9':
				if n >= len(dst) {
					return 0, false
				}
				dst[n] = b
				n++
				i++
			case b == '_' || b == '-':
				i++
			default:
				return 0, false
			}
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:end])
		if r == utf8.RuneError && size == 1 {
			return 0, false
		}
		if unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) {
			i += size
			continue
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			lower := string(unicode.ToLower(r))
			if n+len(lower) > len(dst) {
				return 0, false
			}
			copy(dst[n:], lower)
			n += len(lower)
			i += size
			continue
		}
		return 0, false
	}
	return n, true
}

func (w *credentialCompactWindow) keywordMatch() (kwStart int, header bool, ok bool) {
	if !w.dropped && w.n > 0 && safePlainCompactKeys[string(w.buf[:w.n])] {
		return 0, false, false
	}
	for idx := 0; idx < w.nb; idx++ {
		b := w.bounds[idx]
		suffixLen := w.n - b.compactOff
		if suffixLen <= 0 || suffixLen > maxCredentialKeywordLen {
			continue
		}
		if hdr, matched := lookupCredentialKeyword(w.buf[b.compactOff:w.n]); matched {
			return b.byteOff, hdr, true
		}
	}
	if w.substrMatch {
		if w.nb > 0 {
			kwStart = w.bounds[0].byteOff
		}
		return kwStart, w.substrHeader, true
	}
	return 0, false, false
}

var credentialKeywordPrefixes = func() map[string]bool {
	prefixes := map[string]bool{}
	for _, specs := range credentialKeywordSpecsByLen {
		for _, spec := range specs {
			for n := 1; n < len(spec.compact); n++ {
				prefixes[spec.compact[:n]] = true
			}
		}
	}
	return prefixes
}()

func isCredentialKeywordPrefix(b []byte) bool {
	if len(b) == 0 || len(b) >= maxCredentialKeywordLen {
		return false
	}
	return credentialKeywordPrefixes[string(b)]
}

func (w *credentialCompactWindow) hasKeywordPrefix() bool {
	if w.dropped || w.n == 0 {
		return false
	}
	for idx := 0; idx < w.nb; idx++ {
		b := w.bounds[idx]
		suffixLen := w.n - b.compactOff
		if suffixLen <= 0 || suffixLen >= maxCredentialKeywordLen {
			continue
		}
		if isCredentialKeywordPrefix(w.buf[b.compactOff:w.n]) {
			return true
		}
	}
	return false
}

func isCredentialFragmentStart(s string, pos int) bool {
	if pos < 0 || pos >= len(s) {
		return false
	}
	b := s[pos]
	if b < 0x80 {
		return isTokenIdentByte(b)
	}
	r, size := utf8.DecodeRuneInString(s[pos:])
	if r == utf8.RuneError && size == 1 {
		return false
	}
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}

// nextCredentialFragment skips inline whitespace/control noise, escaped line
// breaks, backslashes/quotes/markers and opening/closing wrappers between
// keyword fragments. There is no fixed byte-gap cap: scanning is linear over
// skipped noise and bounded by the input length.
func nextCredentialFragment(s string, from, lineEnd int, check func(int) bool) (nextPos int, nextContentEnd int, ok bool) {
	pos := from
	curEnd := lineEnd
	skipped := 0
	steps := 0
	for pos < len(s) {
		steps++
		if steps&0xFFF == 0 && check != nil && check(4096) {
			return 0, 0, false
		}
		if pos == curEnd {
			if !isLineBreakByte(s[pos]) {
				break
			}
			if s[pos] == '\r' && pos+1 < len(s) && s[pos+1] == '\n' {
				pos += 2
				skipped += 2
			} else {
				pos++
				skipped++
			}
			curEnd, _ = lineBounds(s, pos)
			continue
		}
		b := s[pos]
		if b < 0x80 {
			if isInlineSpaceControlByte(b) || b == '\\' || b == '"' || b == '\'' ||
				b == '[' || b == '(' || b == '{' || b == ']' || b == ')' || b == '}' {
				if b == '[' {
					if n := matchRedactionMarkerFold(s, pos, curEnd); n > 0 {
						pos += n
						skipped += n
						continue
					}
				}
				pos++
				skipped++
				continue
			}
			break
		}
		r, size := utf8.DecodeRuneInString(s[pos:curEnd])
		if r == utf8.RuneError && size == 1 {
			pos++
			skipped++
			continue
		}
		if isNoiseRune(r) {
			pos += size
			skipped += size
			continue
		}
		break
	}
	if skipped == 0 || !isCredentialFragmentStart(s, pos) {
		return 0, 0, false
	}
	return pos, curEnd, true
}

// parseCredentialToken scans one identifier token starting at start. It
// normalizes the token (case-folding, ignoring _/-/camelCase boundaries/
// whitespace/format/control chars), checks component-boundary suffixes for
// compound keys such as my_aws_access_key_id or myApiKey, reassembles
// fragments split across escaped line breaks when they extend a keyword
// prefix, and returns the matched keyword byte span.
func parseCredentialToken(s string, start, lineEnd int, w *credentialCompactWindow, check func(int) bool) (end int, matched bool, kwStart int, header bool) {
	pendingSep := true
	prevLowerOrDigit := false
	continuations := 0
	i := start
	steps := 0
	var (
		prevW       credentialCompactWindow
		prevEnd     int
		prevMatched bool
		prevKwStart int
		prevHeader  bool
		hasPrev     bool
	)
	for {
	parseChars:
		for i < lineEnd {
			steps++
			if steps&0xFFF == 0 && check != nil && check(4096) {
				return i, false, 0, false
			}
			b := s[i]
			if b < 0x80 {
				switch {
				case isASCIIAlpha(b):
					if pendingSep || (isASCIIUpper(b) && prevLowerOrDigit) {
						w.addBoundary(i)
					}
					pendingSep = false
					w.appendByte(asciiLower(b))
					prevLowerOrDigit = isASCIILower(b)
					i++
				case b >= '0' && b <= '9':
					if pendingSep {
						w.addBoundary(i)
						pendingSep = false
					}
					w.appendByte(b)
					prevLowerOrDigit = true
					i++
				case b == '_' || b == '-':
					pendingSep = true
					prevLowerOrDigit = false
					i++
				case b < 0x20 && !isLineBreakByte(b):
					pendingSep = true
					prevLowerOrDigit = false
					i++
				default:
					break parseChars
				}
				continue
			}
			r, size := utf8.DecodeRuneInString(s[i:lineEnd])
			if r == utf8.RuneError && size == 1 {
				pendingSep = true
				prevLowerOrDigit = false
				i++
				continue
			}
			if isNoiseRune(r) {
				pendingSep = true
				prevLowerOrDigit = false
				i += size
				continue
			}
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				if pendingSep || (unicode.IsUpper(r) && prevLowerOrDigit) {
					w.addBoundary(i)
				}
				pendingSep = false
				lower := string(unicode.ToLower(r))
				for k := 0; k < len(lower); k++ {
					w.appendByte(lower[k])
				}
				prevLowerOrDigit = unicode.IsLower(r) || unicode.IsDigit(r)
				i += size
				continue
			}
			break parseChars
		}
		end = i
		if w.n == 0 {
			return end, false, 0, false
		}
		kwStart, header, matched = w.keywordMatch()
		if hasPrev && !matched && !w.hasKeywordPrefix() {
			// The speculative continuation fragment did not extend a
			// keyword; roll back so later keywords on this line/next line
			// are not skipped.
			*w = prevW
			return prevEnd, prevMatched, prevKwStart, prevHeader
		}
		if w.dropped || (!matched && !w.hasKeywordPrefix()) {
			return end, matched, kwStart, header
		}
		if matched && !w.hasKeywordPrefix() {
			return end, true, kwStart, header
		}
		if continuations >= maxCredentialKeywordLen {
			return end, matched, kwStart, header
		}
		nextPos, nextEnd, ok := nextCredentialFragment(s, i, lineEnd, check)
		if !ok {
			return end, matched, kwStart, header
		}
		prevW = *w
		prevEnd = end
		prevMatched = matched
		prevKwStart = kwStart
		prevHeader = header
		hasPrev = true
		i = nextPos
		lineEnd = nextEnd
		continuations++
		// Continuation fragments are parts of the same token component; do
		// not start a fresh component boundary at the fragment start.
		pendingSep = false
		prevLowerOrDigit = false
	}
}

func skipPhraseBoundary(s string, pos int, check func(int) bool) (int, bool) {
	start := pos
	steps := 0
	for pos < len(s) {
		steps++
		if steps&0xFFF == 0 && check != nil && check(4096) {
			return 0, false
		}
		b := s[pos]
		if b < 0x80 {
			if isLineBreakByte(b) || isInlineSpaceControlByte(b) || b == '\\' || b == '"' || b == '\'' ||
				b == '[' || b == '(' || b == '{' || b == ']' || b == ')' || b == '}' {
				if b == '[' {
					if n := matchRedactionMarkerFold(s, pos, len(s)); n > 0 {
						pos += n
						continue
					}
				}
				pos++
				continue
			}
			break
		}
		r, size := utf8.DecodeRuneInString(s[pos:])
		if r == utf8.RuneError && size == 1 {
			pos++
			continue
		}
		if isNoiseRune(r) {
			pos += size
			continue
		}
		break
	}
	if pos == start {
		return 0, false
	}
	return pos, true
}

func matchCredentialPhrase(s string, firstEnd int, firstCompact []byte, check func(int) bool) (end int, header bool, ok bool) {
	var combined [maxCredentialKeywordLen + 1]byte
	if len(firstCompact) == 0 || len(firstCompact) > maxCredentialKeywordLen {
		return 0, false, false
	}
	total := copy(combined[:], firstCompact)
	bestEnd := 0
	bestHeader := false
	bestOK := false
	pos := firstEnd
	for count := 2; count <= 4; count++ {
		if check != nil && check(0) {
			return 0, false, false
		}
		p, ok := skipPhraseBoundary(s, pos, check)
		if !ok || p >= len(s) || !isCredentialFragmentStart(s, p) {
			break
		}
		nextEnd := scanTokenEnd(s, p, len(s))
		if nextEnd <= p {
			break
		}
		var nextCompact [maxCredentialKeywordLen + 1]byte
		nl, ok := normalizeShortToken(s, p, nextEnd, nextCompact[:])
		if !ok || nl == 0 || total+nl > maxCredentialKeywordLen {
			break
		}
		copy(combined[total:], nextCompact[:nl])
		total += nl
		if hdr, ok := lookupCredentialKeyword(combined[:total]); ok {
			bestEnd = nextEnd
			bestHeader = hdr
			bestOK = true
		}
		pos = nextEnd
	}
	if bestOK {
		return bestEnd, bestHeader, true
	}
	return 0, false, false
}

// findNextCredentialKeyword finds the next credential keyword token at or after
// from within [from, limit). Keyword fragments split across line breaks are
// reassembled while their normalized prefix can still form a keyword.
func findNextCredentialKeyword(s string, from, limit int, check func(int) bool) (credentialKeywordMatch, bool) {
	i := from
	iterations := 0
	for i < limit {
		iterations++
		if iterations&0x3FF == 0 && check != nil && check(4096) {
			return credentialKeywordMatch{}, false
		}
		b := s[i]
		if b < 0x80 {
			if !isTokenStartByte(b) {
				i++
				continue
			}
		} else {
			r, size := utf8.DecodeRuneInString(s[i:limit])
			if r == utf8.RuneError && size == 1 {
				i++
				continue
			}
			if !(unicode.IsLetter(r) || unicode.IsDigit(r)) {
				i += size
				continue
			}
		}
		var window credentialCompactWindow
		end, matched, kwStart, header := parseCredentialToken(s, i, limit, &window, check)
		if check != nil && check(0) {
			return credentialKeywordMatch{}, false
		}
		if end <= i {
			i++
			continue
		}
		if !window.dropped && window.n > 0 && window.n <= maxCredentialKeywordLen && isPhraseFirstToken(window.buf[:window.n]) {
			if pEnd, pHeader, ok := matchCredentialPhrase(s, end, window.buf[:window.n], check); ok {
				return credentialKeywordMatch{start: i, end: pEnd, header: pHeader}, true
			}
			if check != nil && check(0) {
				return credentialKeywordMatch{}, false
			}
		}
		if matched {
			return credentialKeywordMatch{start: kwStart, end: end, header: header}, true
		}
		i = end
	}
	return credentialKeywordMatch{}, false
}

// lineBreakAfter returns the start of the next line when contentEnd sits on a
// line-break delimiter. CRLF counts as one break; bare CR, LF and form feed
// are also line breaks.
func lineBreakAfter(s string, contentEnd int) (int, bool) {
	if contentEnd < 0 || contentEnd >= len(s) {
		return 0, false
	}
	switch s[contentEnd] {
	case '\n':
		return contentEnd + 1, true
	case '\r':
		if contentEnd+1 < len(s) && s[contentEnd+1] == '\n' {
			return contentEnd + 2, true
		}
		return contentEnd + 1, true
	case '\f':
		return contentEnd + 1, true
	default:
		return 0, false
	}
}

func lineBounds(s string, lineStart int) (contentEnd, nextLine int) {
	i := lineStart
	for i < len(s) && !isLineBreakByte(s[i]) {
		i++
	}
	contentEnd = i
	if next, ok := lineBreakAfter(s, contentEnd); ok {
		nextLine = next
	} else {
		nextLine = contentEnd
	}
	return contentEnd, nextLine
}

func lineBoundsContaining(s string, pos int) (lineStart, contentEnd, nextLine int) {
	if pos < 0 {
		pos = 0
	}
	if pos > len(s) {
		pos = len(s)
	}
	lineStart = pos
	for lineStart > 0 && !isLineBreakByte(s[lineStart-1]) {
		lineStart--
	}
	contentEnd, nextLine = lineBounds(s, lineStart)
	return lineStart, contentEnd, nextLine
}

// skipSpacesTabs skips inline ASCII whitespace/control and Unicode
// whitespace/format noise without crossing line breaks.
func skipSpacesTabs(s string, pos, limit int) int {
	for pos < limit {
		b := s[pos]
		if b < 0x80 {
			if isInlineSpaceControlByte(b) {
				pos++
				continue
			}
			break
		}
		r, size := utf8.DecodeRuneInString(s[pos:limit])
		if r == utf8.RuneError && size == 1 {
			pos++
			continue
		}
		if isNoiseRune(r) && r != '\n' && r != '\r' && r != '\f' {
			pos += size
			continue
		}
		break
	}
	return pos
}

// lineLeadingWhitespaceEnd returns the first non-whitespace/control byte of a
// line, used for indentation/continuation detection.
func lineLeadingWhitespaceEnd(s string, lineStart, contentEnd int) int {
	pos := lineStart
	for pos < contentEnd {
		b := s[pos]
		if b < 0x80 {
			if isInlineSpaceControlByte(b) {
				pos++
				continue
			}
			break
		}
		r, size := utf8.DecodeRuneInString(s[pos:contentEnd])
		if r == utf8.RuneError && size == 1 {
			pos++
			continue
		}
		if isNoiseRune(r) {
			pos += size
			continue
		}
		break
	}
	return pos
}

func matchRedactionMarkerFold(s string, pos, limit int) int {
	if pos >= limit || s[pos] != '[' {
		return 0
	}
	const secretMarker = "[REDACTED_SECRET]"
	const marker = "[REDACTED]"
	if pos+len(secretMarker) <= limit && strings.EqualFold(s[pos:pos+len(secretMarker)], secretMarker) {
		return len(secretMarker)
	}
	if pos+len(marker) <= limit && strings.EqualFold(s[pos:pos+len(marker)], marker) {
		return len(marker)
	}
	return 0
}

// scanLineLeadingNoise skips leading ASCII/Unicode whitespace/control,
// backslashes/quotes/closing brackets/redaction markers on a line. It reports
// a leading separator, or that the whole line was noise/blank.
func scanLineLeadingNoise(s string, lineStart, contentEnd int) (pos int, hitSep bool, reachedEnd bool) {
	pos = lineStart
	for pos < contentEnd {
		b := s[pos]
		if b == ':' || b == '=' {
			return pos, true, false
		}
		if b < 0x80 {
			if isInlineSpaceControlByte(b) || b == '\\' || b == '"' || b == '\'' ||
				b == '[' || b == '(' || b == '{' || b == ']' || b == ')' || b == '}' {
				if b == '[' {
					if n := matchRedactionMarkerFold(s, pos, contentEnd); n > 0 {
						pos += n
						continue
					}
				}
				pos++
				continue
			}
			return pos, false, false
		}
		r, size := utf8.DecodeRuneInString(s[pos:contentEnd])
		if r == utf8.RuneError && size == 1 {
			pos++
			continue
		}
		if isNoiseRune(r) {
			pos += size
			continue
		}
		return pos, false, false
	}
	return pos, false, true
}

func findLeadingSeparator(s string, lineStart, contentEnd int) (int, bool) {
	pos, hitSep, _ := scanLineLeadingNoise(s, lineStart, contentEnd)
	return pos, hitSep
}

// quotedTrailingScrubStart inspects content after a closing quote. Plain
// delimiters/attributes and bare suffix secrets are part of the credential
// value (scrub from the returned offset through line end). Structural JSON
// closers and comma-separated quoted JSON object members are preserved so the
// inner scanner can still redact sibling fields independently.
func quotedTrailingScrubStart(s string, closeEnd, contentEnd int, check func(int) bool) (int, bool) {
	pos := closeEnd
	for pos < contentEnd {
		pos = skipSpacesTabs(s, pos, contentEnd)
		if pos >= contentEnd {
			return 0, false
		}
		switch s[pos] {
		case '}', ']', ')':
			pos++
			continue
		case ',':
			p := skipSpacesTabs(s, pos+1, contentEnd)
			if p >= contentEnd {
				return 0, false
			}
			if s[p] == '{' || (s[p] == '[' && matchRedactionMarkerFold(s, p, contentEnd) == 0) {
				return 0, false
			}
			if s[p] == '"' || s[p] == '\'' {
				closePos, _, closed := findClosingQuote(s, p, 0, check)
				if closed {
					after := skipSpacesTabs(s, closePos+1, contentEnd)
					if after < contentEnd && s[after] == ':' {
						return 0, false
					}
				}
			}
			return pos, true
		case '[':
			if n := matchRedactionMarkerFold(s, pos, contentEnd); n > 0 {
				pos += n
				continue
			}
			return pos, true
		default:
			return pos, true
		}
	}
	return 0, false
}

func quoteCloseFollowOK(s string, afterQuote int) bool {
	if afterQuote >= len(s) {
		return true
	}
	b := s[afterQuote]
	if isLineBreakByte(b) {
		return true
	}
	p := skipSpacesTabs(s, afterQuote, len(s))
	if p >= len(s) {
		return true
	}
	switch s[p] {
	case '\r', '\n', '\f', ',', ';', '}', ']', ')', ':', '|', '&', '#':
		return true
	default:
		return false
	}
}

// findClosingQuote locates the closing quote of a quoted value, allowing
// multiline values and matching escaped backslash layers around the delimiter.
func findClosingQuote(s string, quotePos, openBs int, check func(int) bool) (closePos, closeBs int, closed bool) {
	q := s[quotePos]
	bsRun := 0
	steps := 0
	for i := quotePos + 1; i < len(s); i++ {
		steps++
		if steps&0xFFF == 0 && check != nil && check(4096) {
			return 0, 0, false
		}
		b := s[i]
		if b == '\\' {
			bsRun++
			continue
		}
		if b == q {
			bs := bsRun
			bsRun = 0
			if openBs == 0 {
				if bs%2 != 0 {
					continue
				}
			} else if bs != openBs {
				continue
			}
			if !quoteCloseFollowOK(s, i+1) {
				continue
			}
			return i, bs, true
		}
		bsRun = 0
	}
	return 0, 0, false
}

type credentialScanner struct {
	s       string
	rt      *sanitizeRuntime
	collect bool
	edits   []credentialEdit
	found   bool
	expired bool
}

func (sc *credentialScanner) charge(n int) bool {
	if sc.rt != nil && sc.rt.charge(n) {
		sc.expired = true
		return true
	}
	return false
}

func (sc *credentialScanner) addEdit(start, end int) bool {
	if end <= start {
		return false
	}
	sc.found = true
	if !sc.collect {
		return true
	}
	sc.edits = append(sc.edits, credentialEdit{start: start, end: end})
	return false
}

func (sc *credentialScanner) findSeparatorAfterKeyword(kw credentialKeywordMatch, lineStart, contentEnd, nextLine int) (credentialSeparator, bool) {
	s := sc.s
	sepLineStart, sepContentEnd, sepNextLine := lineStart, contentEnd, nextLine
	if kw.end > sepContentEnd {
		sepLineStart = nextLine
		if sepLineStart >= len(s) {
			sepContentEnd, sepNextLine = len(s), len(s)
		} else {
			for sepLineStart < len(s) {
				sepContentEnd, sepNextLine = lineBounds(s, sepLineStart)
				if kw.end <= sepContentEnd || sepNextLine <= sepLineStart {
					break
				}
				sepLineStart = sepNextLine
			}
			if sepLineStart >= len(s) {
				sepContentEnd, sepNextLine = len(s), len(s)
			}
		}
	}
	pos := kw.end
	steps := 0
	for pos < sepContentEnd {
		steps++
		if steps&0xFFF == 0 && sc.charge(4096) {
			return credentialSeparator{}, false
		}
		if sc.expired {
			return credentialSeparator{}, false
		}
		b := s[pos]
		if b == ':' || b == '=' {
			return credentialSeparator{pos: pos, lineStart: sepLineStart, contentEnd: sepContentEnd, nextLine: sepNextLine}, true
		}
		if b < 0x80 {
			if isInlineSpaceControlByte(b) || b == '\\' || b == '"' || b == '\'' ||
				b == '[' || b == '(' || b == '{' || b == ']' || b == ')' || b == '}' {
				if b == '[' {
					if n := matchRedactionMarkerFold(s, pos, sepContentEnd); n > 0 {
						pos += n
						continue
					}
				}
				pos++
				continue
			}
			return credentialSeparator{}, false
		}
		r, size := utf8.DecodeRuneInString(s[pos:sepContentEnd])
		if r == utf8.RuneError && size == 1 {
			pos++
			continue
		}
		if isNoiseRune(r) {
			pos += size
			continue
		}
		return credentialSeparator{}, false
	}
	lookStart := sepNextLine
	for lookStart < len(s) {
		if sc.charge(1) {
			return credentialSeparator{}, false
		}
		cEnd, nLine := lineBounds(s, lookStart)
		if sc.charge(cEnd - lookStart + 1) {
			return credentialSeparator{}, false
		}
		p, hitSep, reachedEnd := scanLineLeadingNoise(s, lookStart, cEnd)
		if hitSep {
			return credentialSeparator{pos: p, lineStart: lookStart, contentEnd: cEnd, nextLine: nLine}, true
		}
		if reachedEnd {
			if nLine <= lookStart {
				break
			}
			lookStart = nLine
			continue
		}
		return credentialSeparator{}, false
	}
	return credentialSeparator{}, false
}

func (sc *credentialScanner) processValueAfterSeparator(sepPos, lineStart, contentEnd, nextLine int) (credentialValueOutcome, bool) {
	s := sc.s
	if sc.expired {
		return credentialValueOutcome{endPos: contentEnd, lineStart: lineStart, contentEnd: contentEnd, nextLine: nextLine}, true
	}
	pos := skipSpacesTabs(s, sepPos+1, contentEnd)
	// If only spaces/backslashes/control noise remain before the line break
	// (including escaped-newline continuation), the value lives on
	// continuation lines.
	p := pos
	for p < contentEnd {
		b := s[p]
		if b < 0x80 {
			if isInlineSpaceControlByte(b) || b == '\\' {
				p++
				continue
			}
			break
		}
		r, size := utf8.DecodeRuneInString(s[p:contentEnd])
		if r == utf8.RuneError && size == 1 {
			p++
			continue
		}
		if isNoiseRune(r) {
			p += size
			continue
		}
		break
	}
	if p >= contentEnd {
		return credentialValueOutcome{endPos: contentEnd, lineStart: lineStart, contentEnd: contentEnd, nextLine: nextLine}, false
	}

	// Detect a quoted value, allowing backslashes before the opening quote
	// (JSON/escaped JSON layers).
	q := pos
	for q < contentEnd && s[q] == '\\' {
		q++
	}
	if q < contentEnd && (s[q] == '"' || s[q] == '\'') {
		openBs := q - pos
		closePos, closeBs, closed := findClosingQuote(s, q, openBs, sc.charge)
		if !closed {
			openEnd := q + 1
			if !isOnlyPlaceholderValue(s[openEnd:]) {
				if stop := sc.addEdit(openEnd, len(s)); stop {
					return credentialValueOutcome{endPos: len(s), lineStart: len(s), contentEnd: len(s), nextLine: len(s)}, true
				}
			}
			return credentialValueOutcome{endPos: len(s), lineStart: len(s), contentEnd: len(s), nextLine: len(s)}, false
		}
		closeEnd := closePos + 1
		closeStart := closePos - closeBs
		closeLineStart, closeContentEnd, closeNextLine := lineStart, contentEnd, nextLine
		for closePos > closeContentEnd && closeNextLine > closeLineStart {
			closeLineStart = closeNextLine
			closeContentEnd, closeNextLine = lineBounds(s, closeLineStart)
		}
		hasTrailing := closeEnd < closeContentEnd
		needScrubTrailing := false
		if hasTrailing {
			if scrubStart, needScrub := quotedTrailingScrubStart(s, closeEnd, closeContentEnd, sc.charge); needScrub {
				// Delimiter + suffix or header attributes after a quoted
				// credential value belong to the same credential value; fail
				// closed and scrub the whole value span through line end.
				needScrubTrailing = !isOnlyPlaceholderValue(s[scrubStart:closeContentEnd])
			}
		}
		if needScrubTrailing {
			if stop := sc.addEdit(pos, closeContentEnd); stop {
				return credentialValueOutcome{endPos: closeContentEnd, lineStart: closeLineStart, contentEnd: closeContentEnd, nextLine: closeNextLine}, true
			}
			return credentialValueOutcome{endPos: closeContentEnd, lineStart: closeLineStart, contentEnd: closeContentEnd, nextLine: closeNextLine}, false
		}
		openEnd := q + 1
		innerStart := closeStart
		if innerStart < openEnd {
			innerStart = openEnd
		}
		if !isOnlyPlaceholderValue(s[openEnd:innerStart]) {
			if stop := sc.addEdit(openEnd, innerStart); stop {
				return credentialValueOutcome{endPos: closeEnd, lineStart: closeLineStart, contentEnd: closeContentEnd, nextLine: closeNextLine, hasTrailing: hasTrailing}, true
			}
		}
		return credentialValueOutcome{endPos: closeEnd, lineStart: closeLineStart, contentEnd: closeContentEnd, nextLine: closeNextLine, hasTrailing: hasTrailing}, false
	}

	// Unquoted value: consume the rest of the line (header and assignment
	// values both fail closed on embedded spaces/attributes/suffixes).
	valStart := pos
	valEnd := contentEnd
	if !isOnlyPlaceholderValue(s[valStart:valEnd]) {
		if stop := sc.addEdit(valStart, valEnd); stop {
			return credentialValueOutcome{endPos: contentEnd, lineStart: lineStart, contentEnd: contentEnd, nextLine: nextLine}, true
		}
	}
	return credentialValueOutcome{endPos: contentEnd, lineStart: lineStart, contentEnd: contentEnd, nextLine: nextLine}, false
}

func (sc *credentialScanner) lineStartsCredentialRecord(lineStart, contentEnd, nextLine int) bool {
	cursor := lineStart
	for cursor < contentEnd {
		kw, ok := findNextCredentialKeyword(sc.s, cursor, contentEnd, sc.charge)
		if !ok {
			return false
		}
		if _, ok := sc.findSeparatorAfterKeyword(kw, lineStart, contentEnd, nextLine); ok {
			return true
		}
		if kw.end > cursor {
			cursor = kw.end
		} else {
			cursor++
		}
	}
	return false
}

func (sc *credentialScanner) consumeContinuations(start int) (int, bool) {
	s := sc.s
	lineStart := start
	for lineStart < len(s) {
		if sc.expired {
			return lineStart, true
		}
		contentEnd, nextLine := lineBounds(s, lineStart)
		if sc.charge(contentEnd - lineStart + 1) {
			return lineStart, true
		}
		line := s[lineStart:contentEnd]
		if lineLeadingWhitespaceEnd(s, lineStart, contentEnd) == contentEnd {
			return lineStart, false
		}
		if _, hitSep, reachedEnd := scanLineLeadingNoise(s, lineStart, contentEnd); !hitSep && reachedEnd {
			lineStart = nextLine
			continue
		}
		if sepPos, ok := findLeadingSeparator(s, lineStart, contentEnd); ok {
			outcome, stop := sc.processValueAfterSeparator(sepPos, lineStart, contentEnd, nextLine)
			if stop {
				return lineStart, true
			}
			if outcome.hasTrailing {
				trailStart := skipSpacesTabs(s, outcome.endPos, contentEnd)
				if trailStart < contentEnd && !isOnlyPlaceholderValue(s[trailStart:contentEnd]) {
					if stop := sc.addEdit(trailStart, contentEnd); stop {
						return lineStart, true
					}
				}
			}
			lineStart = nextLine
			continue
		}
		if sc.lineStartsCredentialRecord(lineStart, contentEnd, nextLine) {
			return lineStart, false
		}
		trimStart := lineLeadingWhitespaceEnd(s, lineStart, contentEnd)
		if trimStart > lineStart {
			if trimStart < contentEnd && !isOnlyPlaceholderValue(s[trimStart:contentEnd]) {
				if stop := sc.addEdit(trimStart, contentEnd); stop {
					return lineStart, true
				}
			}
			lineStart = nextLine
			continue
		}
		trimmed := strings.TrimSpace(line)
		if looksLikeKeyValueLine(trimmed) {
			return lineStart, false
		}
		if len(trimmed) > 0 && trimmed[0] == '[' && matchRedactionMarkerFold(trimmed, 0, len(trimmed)) > 0 {
			if !isOnlyPlaceholderValue(trimmed) {
				if stop := sc.addEdit(trimStart, contentEnd); stop {
					return lineStart, true
				}
			}
			lineStart = nextLine
			continue
		}
		if isBareContinuationToken(trimmed) {
			if trimStart < contentEnd && !isOnlyPlaceholderValue(s[trimStart:contentEnd]) {
				if stop := sc.addEdit(trimStart, contentEnd); stop {
					return lineStart, true
				}
			}
			lineStart = nextLine
			continue
		}
		return lineStart, false
	}
	return lineStart, false
}

func (sc *credentialScanner) scan() {
	s := sc.s
	lineStart := 0
	for lineStart < len(s) {
		if sc.expired {
			return
		}
		contentEnd, nextLine := lineBounds(s, lineStart)
		if sc.charge(contentEnd - lineStart + 1) {
			return
		}
		cursor := lineStart
		lineHasRecord := false
		movedToNextLine := false
		for cursor < contentEnd {
			if sc.expired {
				return
			}
			kw, ok := findNextCredentialKeyword(s, cursor, contentEnd, sc.charge)
			if !ok {
				break
			}
			sep, sepOK := sc.findSeparatorAfterKeyword(kw, lineStart, contentEnd, nextLine)
			if !sepOK {
				if kw.end > cursor {
					cursor = kw.end
				} else {
					cursor++
				}
				continue
			}
			lineHasRecord = true
			outcome, stop := sc.processValueAfterSeparator(sep.pos, sep.lineStart, sep.contentEnd, sep.nextLine)
			if stop {
				return
			}
			if outcome.hasTrailing {
				lineStart = outcome.lineStart
				contentEnd = outcome.contentEnd
				nextLine = outcome.nextLine
				cursor = outcome.endPos
				if cursor < lineStart {
					cursor = lineStart
				}
				continue
			}
			nextPos, stop := sc.consumeContinuations(outcome.nextLine)
			if stop {
				return
			}
			lineStart = nextPos
			movedToNextLine = true
			break
		}
		if movedToNextLine {
			continue
		}
		if lineHasRecord {
			nextPos, stop := sc.consumeContinuations(nextLine)
			if stop {
				return
			}
			lineStart = nextPos
			continue
		}
		if nextLine <= lineStart {
			break
		}
		lineStart = nextLine
	}
}

// scanCredentialText runs the shared credential scanner. In collect mode it
// returns edits to apply; in detect mode it stops at the first edit needed.
func scanCredentialText(s string, rt *sanitizeRuntime, collect bool) (edits []credentialEdit, found bool, expired bool) {
	if s == "" {
		return nil, false, false
	}
	// O(n) prefilter: a credential record must eventually pair its keyword
	// with a ':' or '=' separator (possibly on a folded/escaped continuation
	// line). Separator-free bulk text skips the structural scanner entirely.
	if !strings.ContainsAny(s, ":=") {
		return nil, false, false
	}
	sc := &credentialScanner{s: s, rt: rt, collect: collect}
	sc.scan()
	return sc.edits, sc.found, sc.expired
}

func applyCredentialEdits(s string, edits []credentialEdit) string {
	if len(edits) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	last := 0
	for _, e := range edits {
		start, end := e.start, e.end
		if start < last {
			start = last
		}
		if end <= start || start >= len(s) {
			continue
		}
		if end > len(s) {
			end = len(s)
		}
		b.WriteString(s[last:start])
		b.WriteString(redactedSecretPlaceholder)
		last = end
	}
	b.WriteString(s[last:])
	return b.String()
}

func scrubCredentialTextRuntime(in string, rt *sanitizeRuntime) (string, int) {
	edits, _, expired := scanCredentialText(in, rt, true)
	if expired || len(edits) == 0 {
		return in, 0
	}
	return applyCredentialEdits(in, edits), len(edits)
}

func credentialTextHasResidual(s string) bool {
	if s == "" {
		return false
	}
	_, found, _ := scanCredentialText(s, nil, false)
	return found
}
