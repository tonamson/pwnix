package research

import (
	"regexp"
	"sort"
	"strconv"
	"strings"

	"pwnix/internal/domain"
)

const (
	maxTaintFunctionLines    = 400
	maxTaintTopLevelLookback = 40
	maxTaintSinksPerFile     = 1000
)

type taintOrigin struct {
	Pattern string
	Line    int
}

type taintSinkPoint struct {
	Kind        string
	Line        int
	Column      int
	SnippetHash string
}

// taintMatch is one heuristic intra-procedural taint finding for one query.
type taintMatch struct {
	QueryID     string
	CWE         string
	Severity    string
	File        string
	FileID      string
	Line        int
	Column      int
	SinkKind    string
	SnippetHash string
	SourceKind  string
	SourceLine  int
}

type funcRange struct {
	ID    string
	Name  string
	Start int
	End   int
}

var knownSinkKinds = map[string]bool{
	"sql": true, "command": true, "path": true, "template": true,
	"deserialize": true, "ssrf": true, "crypto": true, "eval": true,
}

var (
	taintEnvSourceRE  = regexp.MustCompile(`(?i)(?:os\.environ|process\.env|\$_env|\bgetenv\s*\(|\benv\b|\.env\b)`)
	taintFileSourceRE = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_])(?:\$?file)(?:$|[^A-Za-z0-9_])|file_get_contents|readfile|File::open|File\.(?:open|read|write)`)
)

// functionRanges derives bounded function/method line spans from indexed
// symbols (next function start - 1, bounded by totalLines). It is
// deterministic and used by both the taint scan and static ranking.
func functionRanges(symbols []domain.SourceSymbol, totalLines int) []funcRange {
	type rawRange struct {
		id, name string
		start    int
	}
	raw := make([]rawRange, 0, len(symbols))
	for _, sym := range symbols {
		if sym.Kind != "function" && sym.Kind != "method" {
			continue
		}
		if sym.Line <= 0 {
			continue
		}
		start := sym.Line
		if totalLines > 0 && start > totalLines {
			continue
		}
		raw = append(raw, rawRange{id: sym.ID, name: sym.Name, start: start})
	}
	sort.Slice(raw, func(i, j int) bool {
		if raw[i].start != raw[j].start {
			return raw[i].start < raw[j].start
		}
		if raw[i].id != raw[j].id {
			return raw[i].id < raw[j].id
		}
		return raw[i].name < raw[j].name
	})
	out := make([]funcRange, 0, len(raw))
	for i, r := range raw {
		end := totalLines
		for j := i + 1; j < len(raw); j++ {
			if raw[j].start > r.start {
				end = raw[j].start - 1
				break
			}
		}
		if totalLines <= 0 {
			end = r.start + maxTaintFunctionLines - 1
		}
		if end < r.start {
			end = r.start
		}
		if end-r.start+1 > maxTaintFunctionLines {
			end = r.start + maxTaintFunctionLines - 1
		}
		out = append(out, funcRange{ID: r.id, Name: r.name, Start: r.start, End: end})
	}
	return out
}

func enclosingFunctionRange(ranges []funcRange, line int) *funcRange {
	var best *funcRange
	for i := range ranges {
		r := &ranges[i]
		if r.Start <= line && line <= r.End {
			if best == nil || r.Start > best.Start || (r.Start == best.Start && r.ID > best.ID) {
				best = r
			}
		}
	}
	if best == nil {
		return nil
	}
	cp := *best
	return &cp
}

func queryPatternKind(pattern string) (isRegex bool, re *regexp.Regexp, literal string) {
	p := strings.TrimSpace(pattern)
	if strings.HasPrefix(p, "re:") {
		re, err := regexp.Compile(strings.TrimPrefix(p, "re:"))
		if err != nil {
			return false, nil, ""
		}
		return true, re, ""
	}
	return false, nil, p
}

func queryPatternMatchesLine(pattern, line string) bool {
	isRegex, re, literal := queryPatternKind(pattern)
	if isRegex {
		return re != nil && re.MatchString(line)
	}
	return literal != "" && strings.Contains(line, literal)
}

func queryMatchesSinkRow(spec QuerySpec, kind, line string) bool {
	for _, sink := range spec.Sinks {
		if sink == kind {
			return true
		}
		if knownSinkKinds[sink] {
			continue
		}
		if queryPatternMatchesLine(sink, line) {
			return true
		}
	}
	for _, rule := range spec.Rules {
		if queryPatternMatchesLine(rule, line) {
			return true
		}
	}
	return false
}

func isPlainWordPattern(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_') {
			return false
		}
	}
	return true
}

func sourcePatternMatches(pattern, expr string) bool {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return false
	}
	switch p {
	case "env":
		return taintEnvSourceRE.MatchString(expr)
	case "file":
		return taintFileSourceRE.MatchString(expr)
	}
	if isPlainWordPattern(p) {
		return identifierPresent(expr, p)
	}
	return strings.Contains(expr, p)
}

func isIdentByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func identifierPresent(expr, name string) bool {
	if name == "" {
		return false
	}
	offset := 0
	for {
		i := strings.Index(expr[offset:], name)
		if i < 0 {
			return false
		}
		start := offset + i
		end := start + len(name)
		beforeOK := start == 0 || !isIdentByte(expr[start-1])
		afterOK := end >= len(expr) || !isIdentByte(expr[end])
		if beforeOK && afterOK {
			return true
		}
		offset = start + 1
	}
}

// stripTaintLiterals removes plain quoted string literal content so SQL
// text such as "SELECT id ..." cannot match a tainted variable named id.
// Interpolated expressions (${...} and f-string {...}) are preserved.
func stripTaintLiterals(expr string) string {
	var b strings.Builder
	b.Grow(len(expr))
	i := 0
	for i < len(expr) {
		c := expr[i]
		if c == '\'' || c == '"' {
			quote := c
			b.WriteByte(' ')
			i++
			for i < len(expr) {
				if expr[i] == '\\' {
					i += 2
					continue
				}
				if expr[i] == quote {
					i++
					break
				}
				if expr[i] == '{' || (expr[i] == '$' && i+1 < len(expr) && expr[i+1] == '{') {
					if expr[i] == '$' {
						i++
					}
					depth := 1
					i++
					for i < len(expr) && depth > 0 {
						ch := expr[i]
						if ch == '{' {
							depth++
						} else if ch == '}' {
							depth--
							if depth == 0 {
								i++
								break
							}
						}
						b.WriteByte(ch)
						i++
					}
					b.WriteByte(' ')
					continue
				}
				i++
			}
			b.WriteByte(' ')
			continue
		}
		if c == '`' {
			b.WriteByte(' ')
			i++
			for i < len(expr) {
				if expr[i] == '\\' {
					i += 2
					continue
				}
				if expr[i] == '`' {
					i++
					break
				}
				if expr[i] == '$' && i+1 < len(expr) && expr[i+1] == '{' {
					depth := 1
					i += 2
					for i < len(expr) && depth > 0 {
						ch := expr[i]
						if ch == '{' {
							depth++
						} else if ch == '}' {
							depth--
							if depth == 0 {
								i++
								break
							}
						}
						b.WriteByte(ch)
						i++
					}
					b.WriteByte(' ')
					continue
				}
				i++
			}
			b.WriteByte(' ')
			continue
		}
		b.WriteByte(c)
		i++
	}
	return b.String()
}

func exprTaint(expr string, spec QuerySpec, tainted map[string]taintOrigin, currentLine int) (taintOrigin, bool) {
	expr = stripTaintLiterals(expr)
	for _, pattern := range spec.Sources {
		if sourcePatternMatches(pattern, expr) {
			return taintOrigin{Pattern: strings.TrimSpace(pattern), Line: currentLine}, true
		}
	}
	names := make([]string, 0, len(tainted))
	for name := range tainted {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if identifierPresent(expr, name) {
			origin := tainted[name]
			if origin.Line == 0 {
				origin.Line = currentLine
			}
			return origin, true
		}
	}
	return taintOrigin{}, false
}

func isTaintCommentLine(trimmed string) bool {
	prefixes := []string{"//", "#", "/*", "*", "<!--"}
	for _, p := range prefixes {
		if strings.HasPrefix(trimmed, p) {
			return true
		}
	}
	return false
}

func stripAssignmentKeywords(trimmed string) string {
	for {
		changed := false
		for _, kw := range []string{"const", "let", "var", "final", "static", "public", "private", "protected", "readonly", "volatile", "local"} {
			if strings.HasPrefix(trimmed, kw) && len(trimmed) > len(kw) && (trimmed[len(kw)] == ' ' || trimmed[len(kw)] == '\t') {
				trimmed = strings.TrimSpace(trimmed[len(kw):])
				changed = true
				break
			}
		}
		if !changed {
			return trimmed
		}
	}
}

func isTaintStatementKeyword(firstWord string) bool {
	switch firstWord {
	case "return", "if", "for", "while", "switch", "case", "catch", "else", "elif",
		"try", "throw", "raise", "import", "from", "package", "func", "function",
		"def", "class", "type", "struct", "interface", "goto", "defer", "go",
		"select", "break", "continue", "use", "namespace", "using":
		return true
	}
	return false
}

func validTaintTypePrefix(prefix string) bool {
	for _, r := range prefix {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '_' || r == '.' || r == '[' || r == ']' || r == '*' || r == '<' || r == '>' || r == ' ' || r == '\t' || r == ':':
		default:
			return false
		}
	}
	return true
}

func findTaintAssignmentOp(s string) (idx, length int) {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ':':
			if i+1 < len(s) && s[i+1] == '=' {
				return i, 2
			}
		case '+':
			if i+1 < len(s) && s[i+1] == '=' {
				return i, 2
			}
		case '=':
			if i+1 < len(s) && (s[i+1] == '=' || s[i+1] == '>') {
				i++
				continue
			}
			if i > 0 {
				prev := s[i-1]
				if prev == '=' || prev == '!' || prev == '<' || prev == '>' {
					continue
				}
			}
			return i, 1
		}
	}
	return -1, 0
}

func parseTaintAssignment(trimmed string) (lhs, rhs, op string, ok bool) {
	if trimmed == "" || isTaintCommentLine(trimmed) {
		return "", "", "", false
	}
	firstWord := trimmed
	if idx := strings.IndexAny(firstWord, " \t"); idx >= 0 {
		firstWord = firstWord[:idx]
	}
	if isTaintStatementKeyword(firstWord) {
		return "", "", "", false
	}
	s := stripAssignmentKeywords(trimmed)
	if strings.HasPrefix(s, "$") {
		s = s[1:]
	}
	i := 0
	for i < len(s) && (isIdentByte(s[i])) {
		i++
	}
	if i == 0 {
		return "", "", "", false
	}
	lhs = s[:i]
	if lhs == "" || isTaintStatementKeyword(lhs) {
		return "", "", "", false
	}
	rest := strings.TrimSpace(s[i:])
	if rest == "" {
		return "", "", "", false
	}
	opLen := 0
	opIdx := -1
	switch {
	case strings.HasPrefix(rest, ":="):
		opIdx, opLen = 0, 2
	case strings.HasPrefix(rest, "+="):
		opIdx, opLen = 0, 2
	case strings.HasPrefix(rest, "="):
		if strings.HasPrefix(rest, "==") {
			return "", "", "", false
		}
		opIdx, opLen = 0, 1
	default:
		opIdx, opLen = findTaintAssignmentOp(rest)
		if opIdx < 0 {
			return "", "", "", false
		}
		prefix := strings.TrimSpace(rest[:opIdx])
		if prefix == "" || !validTaintTypePrefix(prefix) {
			return "", "", "", false
		}
	}
	op = rest[opIdx : opIdx+opLen]
	rhs = strings.TrimSpace(rest[opIdx+opLen:])
	if rhs == "" {
		return "", "", "", false
	}
	return lhs, rhs, op, true
}

// findSinkCallArgs extracts the top-level comma-separated arguments of the
// sink call on line, bounded to a single statement line. It returns false if
// no opening parenthesis is found.
func findSinkCallArgs(line, kind string) ([]string, int, bool) {
	open := -1
	if sinkRulesByKind := sinkRules; len(sinkRulesByKind) > 0 {
		for _, rule := range sinkRulesByKind {
			if rule.kind != kind {
				continue
			}
			loc := rule.re.FindStringIndex(line)
			if loc == nil {
				continue
			}
			if idx := strings.Index(line[loc[0]:], "("); idx >= 0 {
				open = loc[0] + idx
				break
			}
		}
	}
	if open < 0 {
		open = strings.Index(line, "(")
	}
	if open < 0 {
		return nil, 0, false
	}
	args := []string{}
	start := open + 1
	depthParen := 1
	depthBracket := 0
	depthBrace := 0
	var quote byte
	escaped := false
	for i := open + 1; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"', '`':
			quote = c
			continue
		case '(':
			depthParen++
			continue
		case ')':
			depthParen--
			if depthParen == 0 {
				arg := strings.TrimSpace(line[start:i])
				if arg != "" || len(args) > 0 {
					args = append(args, arg)
				}
				return args, open, true
			}
			continue
		case '[':
			depthBracket++
			continue
		case ']':
			if depthBracket > 0 {
				depthBracket--
			}
			continue
		case '{':
			depthBrace++
			continue
		case '}':
			if depthBrace > 0 {
				depthBrace--
			}
			continue
		case ',':
			if depthParen == 1 && depthBracket == 0 && depthBrace == 0 {
				args = append(args, strings.TrimSpace(line[start:i]))
				start = i + 1
			}
		}
	}
	arg := strings.TrimSpace(line[start:])
	if arg != "" || len(args) > 0 {
		args = append(args, arg)
	}
	return args, open, true
}

func sinkLineTainted(line string, point taintSinkPoint, spec QuerySpec, tainted map[string]taintOrigin) (taintOrigin, bool) {
	args, open, ok := findSinkCallArgs(line, point.Kind)
	if !ok {
		return exprTaint(line, spec, tainted, point.Line)
	}
	_ = open
	checkArgs := args
	if point.Kind != "command" && point.Kind != "custom" && len(args) > 0 {
		checkArgs = args[:1]
	}
	for _, arg := range checkArgs {
		if origin, good := exprTaint(arg, spec, tainted, point.Line); good {
			return origin, true
		}
	}
	return taintOrigin{}, false
}

func buildTaintSinkPoints(lines []string, sinks []domain.SourceSink, spec QuerySpec) []taintSinkPoint {
	points := make([]taintSinkPoint, 0)
	seen := map[string]bool{}
	addPoint := func(p taintSinkPoint) {
		if p.Kind == "" || p.Line <= 0 || p.Line > len(lines) {
			return
		}
		if p.Column <= 0 {
			p.Column = 1
		}
		if p.SnippetHash == "" {
			p.SnippetHash = sha256String(strings.TrimSpace(lines[p.Line-1]))
		}
		key := p.Kind + "|" + strconv.Itoa(p.Line) + "|" + strconv.Itoa(p.Column) + "|" + p.SnippetHash
		if seen[key] {
			return
		}
		seen[key] = true
		points = append(points, p)
	}
	for _, sink := range sinks {
		if sink.Line <= 0 || sink.Line > len(lines) {
			continue
		}
		lineText := lines[sink.Line-1]
		if !queryMatchesSinkRow(spec, sink.Kind, lineText) {
			continue
		}
		hash := sink.SnippetHash
		if hash == "" {
			hash = sha256String(strings.TrimSpace(lineText))
		}
		addPoint(taintSinkPoint{Kind: sink.Kind, Line: sink.Line, Column: 1, SnippetHash: hash})
	}
	// Pattern-based sinks (custom QuerySpec Sinks/Rules) may match lines that
	// were not indexed as known sink kinds.
	customPatterns := []string{}
	for _, sink := range spec.Sinks {
		if !knownSinkKinds[sink] {
			customPatterns = append(customPatterns, sink)
		}
	}
	customPatterns = append(customPatterns, spec.Rules...)
	if len(customPatterns) > 0 {
		for i, raw := range lines {
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" || isTaintCommentLine(trimmed) {
				continue
			}
			for _, pattern := range customPatterns {
				if queryPatternMatchesLine(pattern, raw) {
					addPoint(taintSinkPoint{
						Kind: "custom", Line: i + 1, Column: 1,
						SnippetHash: sha256String(trimmed),
					})
					break
				}
			}
		}
	}
	sort.Slice(points, func(i, j int) bool {
		if points[i].Line != points[j].Line {
			return points[i].Line < points[j].Line
		}
		if points[i].Kind != points[j].Kind {
			return points[i].Kind < points[j].Kind
		}
		if points[i].Column != points[j].Column {
			return points[i].Column < points[j].Column
		}
		return points[i].SnippetHash < points[j].SnippetHash
	})
	if len(points) > maxTaintSinksPerFile {
		points = points[:maxTaintSinksPerFile]
	}
	return points
}

// analyzeFileTaint performs a bounded intra-procedural taint scan for one
// query spec over one indexed file. Only assignments, concatenation/format
// expressions and sink argument expressions within the enclosing function
// are considered; calls are never followed interprocedurally.
func analyzeFileTaint(content, language, filePath, fileID string, symbols []domain.SourceSymbol, sinks []domain.SourceSink, spec QuerySpec) []taintMatch {
	_ = language
	lines := splitSourceLines(content)
	if len(lines) == 0 {
		return nil
	}
	ranges := functionRanges(symbols, len(lines))
	points := buildTaintSinkPoints(lines, sinks, spec)
	if len(points) == 0 {
		return nil
	}
	out := make([]taintMatch, 0, len(points))
	seen := map[string]bool{}
	for _, point := range points {
		rangeStart := point.Line - maxTaintTopLevelLookback + 1
		if fr := enclosingFunctionRange(ranges, point.Line); fr != nil {
			rangeStart = fr.Start
		}
		if rangeStart < 1 {
			rangeStart = 1
		}
		if point.Line-rangeStart+1 > maxTaintFunctionLines {
			rangeStart = point.Line - maxTaintFunctionLines + 1
		}
		tainted := map[string]taintOrigin{}
		for lineNo := rangeStart; lineNo <= point.Line; lineNo++ {
			raw := lines[lineNo-1]
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" || isTaintCommentLine(trimmed) {
				continue
			}
			if lineNo == point.Line {
				origin, good := sinkLineTainted(raw, point, spec, tainted)
				if !good {
					continue
				}
				key := spec.ID + "|" + strconv.Itoa(point.Line) + "|" + point.Kind + "|" + point.SnippetHash
				if seen[key] {
					continue
				}
				seen[key] = true
				out = append(out, taintMatch{
					QueryID:     spec.ID,
					CWE:         spec.CWE,
					Severity:    spec.Severity,
					File:        filePath,
					FileID:      fileID,
					Line:        point.Line,
					Column:      point.Column,
					SinkKind:    point.Kind,
					SnippetHash: point.SnippetHash,
					SourceKind:  origin.Pattern,
					SourceLine:  origin.Line,
				})
				continue
			}
			lhs, rhs, op, ok := parseTaintAssignment(trimmed)
			if !ok {
				continue
			}
			origin, good := exprTaint(rhs, spec, tainted, lineNo)
			if good {
				tainted[lhs] = origin
				continue
			}
			if op != "+=" {
				delete(tainted, lhs)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		if out[i].QueryID != out[j].QueryID {
			return out[i].QueryID < out[j].QueryID
		}
		if out[i].SinkKind != out[j].SinkKind {
			return out[i].SinkKind < out[j].SinkKind
		}
		return out[i].SnippetHash < out[j].SnippetHash
	})
	return out
}
