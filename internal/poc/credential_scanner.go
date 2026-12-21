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
	buf     [credentialCompactWindowSize]byte
	n       int
	dropped bool
	bounds  [64]tokenBoundary
	nb      int
}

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

// parseCredentialToken scans one identifier token starting at start. It
// normalizes the token (case-folding, ignoring _/-/Unicode whitespace/format
// chars), checks component-boundary suffixes for compound keys such as
// my_aws_access_key_id, and returns the matched keyword byte span.
func parseCredentialToken(s string, start, limit int, w *credentialCompactWindow) (end int, matched bool, kwStart int, header bool) {
	pendingSep := true
	i := start
	for i < limit {
		b := s[i]
		if b < 0x80 {
			switch {
			case isASCIIAlpha(b):
				if pendingSep {
					w.addBoundary(i)
					pendingSep = false
				}
				w.appendByte(asciiLower(b))
				i++
			case b >= '0' && b <= '9':
				if pendingSep {
					w.addBoundary(i)
					pendingSep = false
				}
				w.appendByte(b)
				i++
			case b == '_' || b == '-':
				pendingSep = true
				i++
			default:
				goto done
			}
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:limit])
		if r == utf8.RuneError && size == 1 {
			break
		}
		if unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) {
			pendingSep = true
			i += size
			continue
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			if pendingSep {
				w.addBoundary(i)
				pendingSep = false
			}
			lower := string(unicode.ToLower(r))
			for k := 0; k < len(lower); k++ {
				w.appendByte(lower[k])
			}
			i += size
			continue
		}
		break
	}
done:
	end = i
	if w.n == 0 {
		return end, false, 0, false
	}
	for idx := 0; idx < w.nb; idx++ {
		b := w.bounds[idx]
		suffixLen := w.n - b.compactOff
		if suffixLen <= 0 || suffixLen > maxCredentialKeywordLen {
			continue
		}
		if hdr, ok := lookupCredentialKeyword(w.buf[b.compactOff:w.n]); ok {
			return end, true, b.byteOff, hdr
		}
	}
	return end, false, 0, false
}

func matchCredentialPhrase(s string, firstEnd int, firstCompact []byte, limit int) (end int, header bool, ok bool) {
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
		p := pos
		for p < limit && (s[p] == ' ' || s[p] == '\t') {
			p++
		}
		if p == pos || p >= limit || !isTokenStartByte(s[p]) {
			break
		}
		nextEnd := scanTokenEnd(s, p, limit)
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
// from within [from, limit).
func findNextCredentialKeyword(s string, from, limit int) (credentialKeywordMatch, bool) {
	i := from
	for i < limit {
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
		end, matched, kwStart, header := parseCredentialToken(s, i, limit, &window)
		if end <= i {
			i++
			continue
		}
		if !window.dropped && window.n > 0 && window.n <= maxCredentialKeywordLen && isPhraseFirstToken(window.buf[:window.n]) {
			if pEnd, pHeader, ok := matchCredentialPhrase(s, end, window.buf[:window.n], limit); ok {
				return credentialKeywordMatch{start: i, end: pEnd, header: pHeader}, true
			}
		}
		if matched {
			return credentialKeywordMatch{start: kwStart, end: end, header: header}, true
		}
		i = end
	}
	return credentialKeywordMatch{}, false
}

func lineBounds(s string, lineStart int) (contentEnd, nextLine int) {
	i := lineStart
	for i < len(s) && s[i] != '\n' {
		i++
	}
	contentEnd = i
	if contentEnd > lineStart && s[contentEnd-1] == '\r' {
		contentEnd--
	}
	nextLine = i
	if nextLine < len(s) && s[nextLine] == '\n' {
		nextLine++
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
	lineStart = strings.LastIndexByte(s[:pos], '\n') + 1
	contentEnd, nextLine = lineBounds(s, lineStart)
	return lineStart, contentEnd, nextLine
}

func skipSpacesTabs(s string, pos, limit int) int {
	for pos < limit {
		b := s[pos]
		if b == ' ' || b == '\t' {
			pos++
			continue
		}
		if b >= 0x80 {
			r, size := utf8.DecodeRuneInString(s[pos:limit])
			if (r != utf8.RuneError || size > 1) && (unicode.IsSpace(r) || unicode.Is(unicode.Cf, r)) {
				pos += size
				continue
			}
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

// scanLineLeadingNoise skips leading spaces/tabs/backslashes/quotes/redaction
// markers/Unicode whitespace on a line. It reports a leading separator, or
// that the whole line was noise/blank.
func scanLineLeadingNoise(s string, lineStart, contentEnd int) (pos int, hitSep bool, reachedEnd bool) {
	pos = lineStart
	for pos < contentEnd {
		b := s[pos]
		if b == ':' || b == '=' {
			return pos, true, false
		}
		if b == ' ' || b == '\t' || b == '\\' || b == '"' || b == '\'' {
			pos++
			continue
		}
		if b == '[' {
			if n := matchRedactionMarkerFold(s, pos, contentEnd); n > 0 {
				pos += n
				continue
			}
			return pos, false, false
		}
		if b >= 0x80 {
			r, size := utf8.DecodeRuneInString(s[pos:contentEnd])
			if (r != utf8.RuneError || size > 1) && (unicode.IsSpace(r) || unicode.Is(unicode.Cf, r)) {
				pos += size
				continue
			}
		}
		return pos, false, false
	}
	return pos, false, true
}

func findLeadingSeparator(s string, lineStart, contentEnd int) (int, bool) {
	pos, hitSep, _ := scanLineLeadingNoise(s, lineStart, contentEnd)
	return pos, hitSep
}

func isTrailingDelimiterByte(b byte) bool {
	switch b {
	case ',', '}', ']', ')':
		return true
	default:
		return false
	}
}

func quoteCloseFollowOK(s string, afterQuote int) bool {
	if afterQuote >= len(s) {
		return true
	}
	b := s[afterQuote]
	if b == '\r' || b == '\n' {
		return true
	}
	p := skipSpacesTabs(s, afterQuote, len(s))
	if p >= len(s) {
		return true
	}
	switch s[p] {
	case '\r', '\n', ',', ';', '}', ']', ')', ':', '|', '&', '#':
		return true
	default:
		return false
	}
}

// findClosingQuote locates the closing quote of a quoted value, allowing
// multiline values and matching escaped backslash layers around the delimiter.
func findClosingQuote(s string, quotePos, openBs int) (closePos, closeBs int, closed bool) {
	q := s[quotePos]
	bsRun := 0
	for i := quotePos + 1; i < len(s); i++ {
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
	pos := kw.end
	for pos < contentEnd {
		b := s[pos]
		if b == ':' || b == '=' {
			return credentialSeparator{pos: pos, lineStart: lineStart, contentEnd: contentEnd, nextLine: nextLine}, true
		}
		if b == ' ' || b == '\t' || b == '\\' || b == '"' || b == '\'' {
			pos++
			continue
		}
		if b == '[' {
			if n := matchRedactionMarkerFold(s, pos, contentEnd); n > 0 {
				pos += n
				continue
			}
			return credentialSeparator{}, false
		}
		if b >= 0x80 {
			r, size := utf8.DecodeRuneInString(s[pos:contentEnd])
			if (r != utf8.RuneError || size > 1) && (unicode.IsSpace(r) || unicode.Is(unicode.Cf, r)) {
				pos += size
				continue
			}
		}
		return credentialSeparator{}, false
	}
	lookStart := nextLine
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
			lookStart = nLine
			continue
		}
		return credentialSeparator{}, false
	}
	return credentialSeparator{}, false
}

func (sc *credentialScanner) processValueAfterSeparator(sepPos, lineStart, contentEnd, nextLine int, header bool) (credentialValueOutcome, bool) {
	s := sc.s
	if sc.expired {
		return credentialValueOutcome{endPos: contentEnd, lineStart: lineStart, contentEnd: contentEnd, nextLine: nextLine}, true
	}
	pos := skipSpacesTabs(s, sepPos+1, contentEnd)
	// If only spaces/backslashes remain before the line break (including
	// escaped-newline continuation), the value lives on continuation lines.
	p := pos
	for p < contentEnd {
		b := s[p]
		if b == ' ' || b == '\t' || b == '\\' {
			p++
			continue
		}
		if b >= 0x80 {
			r, size := utf8.DecodeRuneInString(s[p:contentEnd])
			if (r != utf8.RuneError || size > 1) && (unicode.IsSpace(r) || unicode.Is(unicode.Cf, r)) {
				p += size
				continue
			}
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
		closePos, closeBs, closed := findClosingQuote(s, q, openBs)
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
		closeLineStart, closeContentEnd, closeNextLine := lineBoundsContaining(s, closePos)
		hasTrailing := closeEnd < closeContentEnd
		if header && hasTrailing {
			trail := skipSpacesTabs(s, closeEnd, closeContentEnd)
			if trail < closeContentEnd && !isTrailingDelimiterByte(s[trail]) {
				// Header attributes after a quoted value (e.g. Cookie "; Path=/")
				// belong to the same credential value; scrub the whole span.
				if !isOnlyPlaceholderValue(s[pos:closeContentEnd]) {
					if stop := sc.addEdit(pos, closeContentEnd); stop {
						return credentialValueOutcome{endPos: closeContentEnd, lineStart: closeLineStart, contentEnd: closeContentEnd, nextLine: closeNextLine}, true
					}
				}
				return credentialValueOutcome{endPos: closeContentEnd, lineStart: closeLineStart, contentEnd: closeContentEnd, nextLine: closeNextLine}, false
			}
		}
		openEnd := q + 1
		if closeStart < openEnd {
			closeStart = openEnd
		}
		if !isOnlyPlaceholderValue(s[openEnd:closeStart]) {
			if stop := sc.addEdit(openEnd, closeStart); stop {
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
		kw, ok := findNextCredentialKeyword(sc.s, cursor, contentEnd)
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
		if strings.TrimSpace(line) == "" {
			return lineStart, false
		}
		if _, hitSep, reachedEnd := scanLineLeadingNoise(s, lineStart, contentEnd); !hitSep && reachedEnd {
			lineStart = nextLine
			continue
		}
		if sepPos, ok := findLeadingSeparator(s, lineStart, contentEnd); ok {
			outcome, stop := sc.processValueAfterSeparator(sepPos, lineStart, contentEnd, nextLine, false)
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
		if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') {
			trimStart := lineStart
			for trimStart < contentEnd && (s[trimStart] == ' ' || s[trimStart] == '\t') {
				trimStart++
			}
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
				trimStart := lineStart
				for trimStart < contentEnd && (s[trimStart] == ' ' || s[trimStart] == '\t') {
					trimStart++
				}
				if stop := sc.addEdit(trimStart, contentEnd); stop {
					return lineStart, true
				}
			}
			lineStart = nextLine
			continue
		}
		if isBareContinuationToken(trimmed) {
			trimStart := lineStart
			for trimStart < contentEnd && (s[trimStart] == ' ' || s[trimStart] == '\t') {
				trimStart++
			}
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
		if sepPos, ok := findLeadingSeparator(s, lineStart, contentEnd); ok {
			outcome, stop := sc.processValueAfterSeparator(sepPos, lineStart, contentEnd, nextLine, false)
			if stop {
				return
			}
			if outcome.hasTrailing {
				trailStart := skipSpacesTabs(s, outcome.endPos, contentEnd)
				if trailStart < contentEnd && !isOnlyPlaceholderValue(s[trailStart:contentEnd]) {
					if stop := sc.addEdit(trailStart, contentEnd); stop {
						return
					}
				}
			}
			nextPos, stop := sc.consumeContinuations(outcome.nextLine)
			if stop {
				return
			}
			lineStart = nextPos
			continue
		}
		cursor := lineStart
		lineHasRecord := false
		movedToNextLine := false
		for cursor < contentEnd {
			if sc.expired {
				return
			}
			kw, ok := findNextCredentialKeyword(s, cursor, contentEnd)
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
			outcome, stop := sc.processValueAfterSeparator(sep.pos, sep.lineStart, sep.contentEnd, sep.nextLine, kw.header)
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
