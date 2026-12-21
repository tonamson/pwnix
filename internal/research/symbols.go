package research

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxSymbolsPerFile      = 2000
	maxSymbolSignatureRune = 240
	maxCallsPerFile        = 2000
)

// ExtractedSymbol is one deterministic lexical symbol candidate.
type ExtractedSymbol struct {
	Name      string
	Kind      string
	Signature string
	Line      int
	Col       int
}

// ExtractSymbols performs bounded regex/lexical extraction for the supported
// languages. It returns function/class/method/global/import symbols with
// 1-based line and rune column and a bounded signature line.
func ExtractSymbols(language, content string) []ExtractedSymbol {
	lines := splitSourceLines(content)
	out := []ExtractedSymbol{}
	seen := map[string]bool{}
	add := func(name, kind string, line, byteStart int, signature string) {
		name = strings.TrimSpace(name)
		if name == "" || len(out) >= maxSymbolsPerFile {
			return
		}
		lineNumber := line + 1
		col := runeColumn(lines[line], byteStart)
		key := kind + "|" + name + "|" + itoa(lineNumber) + "|" + itoa(col)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, ExtractedSymbol{
			Name:      truncateRunes(name, 128),
			Kind:      kind,
			Signature: truncateRunes(strings.TrimSpace(signature), maxSymbolSignatureRune),
			Line:      lineNumber,
			Col:       col,
		})
	}
	switch language {
	case LangGo:
		extractGoSymbols(lines, add)
	case LangPython:
		extractPythonSymbols(lines, add)
	case LangJavaScript, LangTypeScript:
		extractJSSymbols(lines, add)
	case LangC, LangCPP:
		extractCSymbols(lines, add)
	case LangJava:
		extractJavaSymbols(lines, add)
	case LangPHP:
		extractPHPSymbols(lines, add)
	case LangRuby:
		extractRubySymbols(lines, add)
	case LangRust:
		extractRustSymbols(lines, add)
	case LangCSharp:
		extractCSharpSymbols(lines, add)
	default:
		return []ExtractedSymbol{}
	}
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [24]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func truncateRunes(s string, max int) string {
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	return string([]rune(s)[:max])
}

func runeColumn(line string, byteOffset int) int {
	if byteOffset < 0 {
		byteOffset = 0
	}
	if byteOffset > len(line) {
		byteOffset = len(line)
	}
	return utf8.RuneCountInString(line[:byteOffset]) + 1
}

func leadingIndent(line string) int {
	count := 0
	for _, r := range line {
		if r == ' ' {
			count++
		} else if r == '\t' {
			count += 4
		} else {
			break
		}
	}
	return count
}

func firstNonSpace(line string) int {
	for i, r := range line {
		if !unicode.IsSpace(r) {
			return i
		}
	}
	return len(line)
}

func mustRe(pattern string) *regexp.Regexp {
	return regexp.MustCompile(pattern)
}

// --- Go -------------------------------------------------------------------

func extractGoSymbols(lines []string, add func(name, kind string, line, byteStart int, signature string)) {
	inImportBlock := false
	inVarBlock := false
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		if inImportBlock {
			if strings.HasPrefix(line, ")") {
				inImportBlock = false
				continue
			}
			if m := goImportPathRE.FindStringSubmatchIndex(raw); m != nil {
				add(strings.Trim(raw[m[2]:m[3]], `"`), "import", i, m[2], raw)
			}
			continue
		}
		if inVarBlock {
			if strings.HasPrefix(line, ")") {
				inVarBlock = false
				continue
			}
			if m := goBlockVarRE.FindStringSubmatchIndex(raw); m != nil {
				name := raw[m[2]:m[3]]
				// start at name
				idx := strings.Index(raw[m[2]:], name)
				add(name, "global", i, m[2]+maxInt(idx, 0), raw)
			}
			continue
		}
		switch {
		case goImportBlockStartRE.MatchString(raw):
			inImportBlock = true
			continue
		case goVarBlockStartRE.MatchString(raw):
			inVarBlock = true
			continue
		}
		if m := goImportSingleRE.FindStringSubmatchIndex(raw); m != nil {
			add(raw[m[2]:m[3]], "import", i, m[2], raw)
			continue
		}
		if m := goMethodRE.FindStringSubmatchIndex(raw); m != nil {
			add(raw[m[2]:m[3]], "method", i, m[2], raw)
			continue
		}
		if m := goFuncRE.FindStringSubmatchIndex(raw); m != nil {
			add(raw[m[2]:m[3]], "function", i, m[2], raw)
			continue
		}
		if m := goTypeRE.FindStringSubmatchIndex(raw); m != nil {
			kind := "class"
			add(raw[m[2]:m[3]], kind, i, m[2], raw)
			continue
		}
		if m := goGlobalRE.FindStringSubmatchIndex(raw); m != nil {
			add(raw[m[2]:m[3]], "global", i, m[2], raw)
			continue
		}
	}
}

var (
	goImportBlockStartRE = mustRe(`^\s*import\s*\(\s*$`)
	goImportSingleRE     = mustRe(`^\s*import\s+(?:[A-Za-z_.][A-Za-z0-9_.]*\s+)?"([^"]+)"`)
	goImportPathRE       = mustRe(`^\s*(?:[A-Za-z_.][A-Za-z0-9_.]*\s+)?"([^"]+)"`)
	goVarBlockStartRE    = mustRe(`^\s*(?:var|const)\s*\(\s*$`)
	goBlockVarRE         = mustRe(`^\s*([A-Za-z_][A-Za-z0-9_]*)\b`)
	goMethodRE           = mustRe(`^\s*func\s*\([^)]*\)\s*([A-Za-z_][A-Za-z0-9_]*)\s*[\[(]`)
	goFuncRE             = mustRe(`^\s*func\s+([A-Za-z_][A-Za-z0-9_]*)\s*[\[(]`)
	goTypeRE             = mustRe(`^\s*type\s+([A-Za-z_][A-Za-z0-9_]*)\s+(?:struct|interface)\b`)
	goGlobalRE           = mustRe(`^(?:var|const)\s+([A-Za-z_][A-Za-z0-9_]*)\b`)
)

// --- Python ---------------------------------------------------------------

func extractPythonSymbols(lines []string, add func(name, kind string, line, byteStart int, signature string)) {
	classIndent := -1
	for i, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := leadingIndent(raw)
		if classIndent >= 0 && indent <= classIndent {
			classIndent = -1
		}
		if m := pyClassRE.FindStringSubmatchIndex(raw); m != nil {
			add(raw[m[2]:m[3]], "class", i, m[2], raw)
			classIndent = indent
			continue
		}
		if m := pyDefRE.FindStringSubmatchIndex(raw); m != nil {
			kind := "function"
			if classIndent >= 0 && indent > classIndent {
				kind = "method"
			}
			add(raw[m[2]:m[3]], kind, i, m[2], raw)
			continue
		}
		if m := pyFromRE.FindStringSubmatchIndex(raw); m != nil {
			add(raw[m[2]:m[3]], "import", i, m[2], raw)
			continue
		}
		if m := pyImportRE.FindStringSubmatchIndex(raw); m != nil {
			rest := raw[m[2]:m[3]]
			for _, part := range strings.Split(rest, ",") {
				name := strings.TrimSpace(part)
				if idx := strings.Index(name, " as "); idx >= 0 {
					name = strings.TrimSpace(name[:idx])
				}
				if name == "" {
					continue
				}
				start := strings.Index(raw, name)
				if start < 0 {
					start = m[2]
				}
				add(name, "import", i, start, raw)
			}
			continue
		}
		if indent == 0 {
			if m := pyGlobalRE.FindStringSubmatchIndex(raw); m != nil {
				add(raw[m[2]:m[3]], "global", i, m[2], raw)
			}
		}
	}
}

var (
	pyClassRE  = mustRe(`^\s*class\s+([A-Za-z_][A-Za-z0-9_]*)`)
	pyDefRE    = mustRe(`^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	pyFromRE   = mustRe(`^\s*from\s+([A-Za-z_][A-Za-z0-9_.]*)\s+import\b`)
	pyImportRE = mustRe(`^\s*import\s+([A-Za-z_][A-Za-z0-9_.,\s]*)`)
	pyGlobalRE = mustRe(`^([A-Za-z_][A-Za-z0-9_]*)\s*=`)
)

// --- JavaScript / TypeScript ---------------------------------------------

func extractJSSymbols(lines []string, add func(name, kind string, line, byteStart int, signature string)) {
	classDepth := 0
	braceDepth := 0
	classIndent := -1
	for i, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") {
			continue
		}
		indent := leadingIndent(raw)
		if classIndent >= 0 && braceDepth <= classDepth && indent <= classIndent {
			classIndent = -1
		}
		if m := jsClassRE.FindStringSubmatchIndex(raw); m != nil {
			add(raw[m[2]:m[3]], "class", i, m[2], raw)
			classDepth = braceDepth
			classIndent = indent
		} else if m := jsFunctionRE.FindStringSubmatchIndex(raw); m != nil {
			add(raw[m[2]:m[3]], "function", i, m[2], raw)
		} else if m := jsArrowRE.FindStringSubmatchIndex(raw); m != nil {
			add(raw[m[2]:m[3]], "function", i, m[2], raw)
		} else if m := jsImportRE.FindStringSubmatchIndex(raw); m != nil {
			add(raw[m[2]:m[3]], "import", i, m[2], raw)
		} else if m := jsRequireRE.FindStringSubmatchIndex(raw); m != nil {
			add(raw[m[2]:m[3]], "import", i, m[2], raw)
		} else if m := jsInterfaceRE.FindStringSubmatchIndex(raw); m != nil {
			add(raw[m[2]:m[3]], "class", i, m[2], raw)
		} else if classIndent >= 0 && braceDepth >= classDepth && indent > classIndent {
			if m := jsMethodRE.FindStringSubmatchIndex(raw); m != nil {
				name := raw[m[2]:m[3]]
				if !jsControlKeywords[name] {
					add(name, "method", i, m[2], raw)
				}
			} else if m := jsGlobalRE.FindStringSubmatchIndex(raw); m != nil {
				add(raw[m[2]:m[3]], "global", i, m[2], raw)
			}
		} else if m := jsGlobalRE.FindStringSubmatchIndex(raw); m != nil {
			add(raw[m[2]:m[3]], "global", i, m[2], raw)
		}
		braceDepth += strings.Count(raw, "{") - strings.Count(raw, "}")
	}
}

var (
	jsClassRE     = mustRe(`^\s*(?:export\s+)?(?:default\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)`)
	jsFunctionRE  = mustRe(`^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\(`)
	jsArrowRE     = mustRe(`^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*=>`)
	jsImportRE    = mustRe(`^\s*import\s+(?:.*\s+from\s+)?["']([^"']+)["']`)
	jsRequireRE   = mustRe(`^\s*(?:const|let|var)\s+[^=]+=\s*require\s*\(\s*["']([^"']+)["']\s*\)`)
	jsInterfaceRE = mustRe(`^\s*(?:export\s+)?(?:default\s+)?interface\s+([A-Za-z_$][A-Za-z0-9_$]*)`)
	jsMethodRE    = mustRe(`^\s+(?:static\s+)?(?:async\s+)?(?:get\s+|set\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*\([^)]*\)\s*\{`)
	jsGlobalRE    = mustRe(`^(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=`)
)

var jsControlKeywords = map[string]bool{
	"if": true, "for": true, "while": true, "switch": true, "catch": true, "return": true,
	"function": true, "constructor": true, "new": true,
}

// --- C / C++ --------------------------------------------------------------

func extractCSymbols(lines []string, add func(name, kind string, line, byteStart int, signature string)) {
	for i, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") {
			continue
		}
		if m := cIncludeRE.FindStringSubmatchIndex(raw); m != nil {
			add(raw[m[2]:m[3]], "import", i, m[2], raw)
			continue
		}
		if m := cClassRE.FindStringSubmatchIndex(raw); m != nil {
			add(raw[m[2]:m[3]], "class", i, m[2], raw)
			continue
		}
		if m := cDefineRE.FindStringSubmatchIndex(raw); m != nil {
			add(raw[m[2]:m[3]], "global", i, m[2], raw)
			continue
		}
		if m := cFuncRE.FindStringSubmatchIndex(raw); m != nil {
			name := raw[m[2]:m[3]]
			nameStart := m[2]
			kind := "function"
			if idx := strings.LastIndex(name, "::"); idx >= 0 {
				name = name[idx+2:]
				nameStart = m[2] + idx + 2
				kind = "method"
			}
			if !cControlKeywords[name] && (strings.Contains(trimmed, "{") || cNextNonBlankStartsBrace(lines, i)) {
				add(name, kind, i, nameStart, raw)
				continue
			}
		}
		if !strings.Contains(trimmed, "(") {
			if m := cGlobalRE.FindStringSubmatchIndex(raw); m != nil {
				add(raw[m[4]:m[5]], "global", i, m[4], raw)
			}
		}
	}
}

func cNextNonBlankStartsBrace(lines []string, i int) bool {
	for j := i + 1; j < len(lines) && j <= i+3; j++ {
		trimmed := strings.TrimSpace(lines[j])
		if trimmed == "" {
			continue
		}
		return strings.HasPrefix(trimmed, "{")
	}
	return false
}

var (
	cIncludeRE = mustRe(`^\s*#\s*include\s*[<"]([^>"]+)[>"]`)
	cClassRE   = mustRe(`^\s*(?:class|struct)\s+([A-Za-z_][A-Za-z0-9_]*)`)
	cDefineRE  = mustRe(`^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)`)
	cFuncRE    = mustRe(`^\s*(?:[A-Za-z_][A-Za-z0-9_:<>,\s\*&]+?[\s\*&]+)?([A-Za-z_][A-Za-z0-9_:]*)\s*\([^;]*\)\s*(?:const\s*)?(?:noexcept\s*)?\{?\s*$`)
	cGlobalRE  = mustRe(`^(?:static\s+|extern\s+|const\s+|unsigned\s+|signed\s+|long\s+|short\s+)*(?:int|char|float|double|long|short|size_t|bool|void|[A-Za-z_][A-Za-z0-9_]*)\s+(\*?\s*)([A-Za-z_][A-Za-z0-9_]*)\s*(?:=[^;]*)?;`)
)

var cControlKeywords = map[string]bool{
	"if": true, "for": true, "while": true, "switch": true, "catch": true, "return": true,
	"sizeof": true, "else": true, "do": true, "typedef": true, "struct": true, "union": true,
	"enum": true, "namespace": true, "using": true, "class": true, "template": true,
}

// --- Java -----------------------------------------------------------------

func extractJavaSymbols(lines []string, add func(name, kind string, line, byteStart int, signature string)) {
	for i, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") {
			continue
		}
		if m := javaImportRE.FindStringSubmatchIndex(raw); m != nil {
			add(raw[m[2]:m[3]], "import", i, m[2], raw)
			continue
		}
		if m := javaClassRE.FindStringSubmatchIndex(raw); m != nil {
			add(raw[m[2]:m[3]], "class", i, m[2], raw)
			continue
		}
		if m := javaConstructorRE.FindStringSubmatchIndex(raw); m != nil {
			add(raw[m[2]:m[3]], "method", i, m[2], raw)
			continue
		}
		if m := javaMethodRE.FindStringSubmatchIndex(raw); m != nil {
			name := raw[m[2]:m[3]]
			if !javaControlKeywords[name] {
				add(name, "method", i, m[2], raw)
				continue
			}
		}
		if !strings.Contains(trimmed, "(") {
			if m := javaFieldRE.FindStringSubmatchIndex(raw); m != nil {
				add(raw[m[2]:m[3]], "global", i, m[2], raw)
			}
		}
	}
}

var (
	javaImportRE      = mustRe(`^\s*import\s+(?:static\s+)?([A-Za-z_][A-Za-z0-9_.*]*)\s*;`)
	javaClassRE       = mustRe(`^\s*(?:(?:public|private|protected|abstract|final|static)\s+)*(?:class|interface|enum|record)\s+([A-Za-z_][A-Za-z0-9_]*)`)
	javaConstructorRE = mustRe(`^\s*(?:public|protected|private)\s+([A-Z][A-Za-z0-9_]*)\s*\([^;]*\)`)
	javaMethodRE      = mustRe(`^\s*(?:(?:public|private|protected|static|final|abstract|synchronized|native|default)\s+)+[\w<>\[\], ?.]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^;]*\)`)
	javaFieldRE       = mustRe(`^\s*(?:(?:public|private|protected|static|final|volatile|transient)\s+)+[\w<>\[\], ?.]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:=[^;]*)?;`)
)

var javaControlKeywords = map[string]bool{
	"if": true, "for": true, "while": true, "switch": true, "catch": true, "return": true,
	"new": true, "throw": true, "synchronized": true, "assert": true,
}

// --- PHP ------------------------------------------------------------------

func extractPHPSymbols(lines []string, add func(name, kind string, line, byteStart int, signature string)) {
	classDepth := 0
	braceDepth := 0
	for i, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if m := phpUseRE.FindStringSubmatchIndex(raw); m != nil {
			add(raw[m[2]:m[3]], "import", i, m[2], raw)
			continue
		}
		if m := phpRequireRE.FindStringSubmatchIndex(raw); m != nil {
			add(raw[m[2]:m[3]], "import", i, m[2], raw)
			continue
		}
		if m := phpClassRE.FindStringSubmatchIndex(raw); m != nil {
			add(raw[m[2]:m[3]], "class", i, m[2], raw)
			classDepth = braceDepth
			braceDepth += strings.Count(raw, "{") - strings.Count(raw, "}")
			continue
		}
		if m := phpFuncRE.FindStringSubmatchIndex(raw); m != nil {
			kind := "function"
			if braceDepth > classDepth || (len(trimmed) > 8 && strings.Contains(trimmed, "function") && leadingIndent(raw) > 0) {
				kind = "method"
			}
			add(raw[m[2]:m[3]], kind, i, m[2], raw)
		} else if m := phpGlobalRE.FindStringSubmatchIndex(raw); m != nil {
			add(raw[m[2]:m[3]], "global", i, m[2], raw)
		}
		braceDepth += strings.Count(raw, "{") - strings.Count(raw, "}")
	}
}

var (
	phpUseRE     = mustRe(`^\s*use\s+([A-Za-z_][A-Za-z0-9_\\]*)(?:\s+as\s+[A-Za-z_][A-Za-z0-9_]*)?\s*;`)
	phpRequireRE = mustRe(`^\s*(?:require|include)(?:_once)?\s*\(?\s*["']([^"']+)["']`)
	phpClassRE   = mustRe(`^\s*(?:abstract\s+|final\s+)?class\s+([A-Za-z_][A-Za-z0-9_]*)`)
	phpFuncRE    = mustRe(`^\s*(?:(?:public|private|protected|static|final|abstract)\s+)*function\s+&?\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	phpGlobalRE  = mustRe(`^\$([A-Za-z_][A-Za-z0-9_]*)\s*=`)
)

// --- Ruby -----------------------------------------------------------------

func extractRubySymbols(lines []string, add func(name, kind string, line, byteStart int, signature string)) {
	classIndent := -1
	for i, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := leadingIndent(raw)
		if trimmed == "end" && classIndent >= 0 && indent <= classIndent {
			classIndent = -1
			continue
		}
		if m := rubyClassRE.FindStringSubmatchIndex(raw); m != nil {
			add(raw[m[2]:m[3]], "class", i, m[2], raw)
			classIndent = indent
			continue
		}
		if m := rubyDefRE.FindStringSubmatchIndex(raw); m != nil {
			kind := "function"
			if classIndent >= 0 && indent > classIndent {
				kind = "method"
			}
			add(raw[m[2]:m[3]], kind, i, m[2], raw)
			continue
		}
		if m := rubyRequireRE.FindStringSubmatchIndex(raw); m != nil {
			add(raw[m[2]:m[3]], "import", i, m[2], raw)
			continue
		}
		if indent == 0 {
			if m := rubyGlobalRE.FindStringSubmatchIndex(raw); m != nil {
				add(raw[m[2]:m[3]], "global", i, m[2], raw)
			}
		}
	}
}

var (
	rubyClassRE   = mustRe(`^\s*(?:class|module)\s+([A-Z][A-Za-z0-9_:]*)`)
	rubyDefRE     = mustRe(`^\s*def\s+(?:self\.)?([A-Za-z_][A-Za-z0-9_!?=]*)`)
	rubyRequireRE = mustRe(`^\s*require(?:_relative)?\s+["']([^"']+)["']`)
	rubyGlobalRE  = mustRe(`^([A-Z_][A-Z0-9_]*|[a-z_][A-Za-z0-9_]*)\s*=`)
)

// --- Rust -----------------------------------------------------------------

func extractRustSymbols(lines []string, add func(name, kind string, line, byteStart int, signature string)) {
	implDepth := -1
	braceDepth := 0
	for i, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") {
			continue
		}
		if m := rustUseRE.FindStringSubmatchIndex(raw); m != nil {
			add(strings.TrimSpace(raw[m[2]:m[3]]), "import", i, m[2], raw)
		} else if m := rustExternRE.FindStringSubmatchIndex(raw); m != nil {
			add(raw[m[2]:m[3]], "import", i, m[2], raw)
		} else if m := rustClassRE.FindStringSubmatchIndex(raw); m != nil {
			add(raw[m[2]:m[3]], "class", i, m[2], raw)
		} else if m := rustImplRE.FindStringSubmatchIndex(raw); m != nil {
			implDepth = braceDepth
			braceDepth += strings.Count(raw, "{") - strings.Count(raw, "}")
			continue
		} else if m := rustFnRE.FindStringSubmatchIndex(raw); m != nil {
			kind := "function"
			if implDepth >= 0 && braceDepth > implDepth {
				kind = "method"
			}
			add(raw[m[2]:m[3]], kind, i, m[2], raw)
		} else if m := rustGlobalRE.FindStringSubmatchIndex(raw); m != nil {
			add(raw[m[2]:m[3]], "global", i, m[2], raw)
		}
		braceDepth += strings.Count(raw, "{") - strings.Count(raw, "}")
		if implDepth >= 0 && braceDepth <= implDepth {
			implDepth = -1
		}
	}
}

var (
	rustUseRE    = mustRe(`^\s*use\s+([^;]+);`)
	rustExternRE = mustRe(`^\s*extern\s+crate\s+([A-Za-z_][A-Za-z0-9_]*)`)
	rustClassRE  = mustRe(`^\s*(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum|trait)\s+([A-Za-z_][A-Za-z0-9_]*)`)
	rustImplRE   = mustRe(`^\s*impl(?:<[^>]*>)?\s+(?:[A-Za-z_][A-Za-z0-9_]*::)*([A-Za-z_][A-Za-z0-9_]*)`)
	rustFnRE     = mustRe(`^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:const\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)`)
	rustGlobalRE = mustRe(`^(?:pub(?:\([^)]*\))?\s+)?(?:const|static)\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*:`)
)

// --- C# -------------------------------------------------------------------

func extractCSharpSymbols(lines []string, add func(name, kind string, line, byteStart int, signature string)) {
	classDepth := 0
	braceDepth := 0
	for i, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") {
			continue
		}
		if m := csUsingRE.FindStringSubmatchIndex(raw); m != nil {
			add(raw[m[2]:m[3]], "import", i, m[2], raw)
			continue
		}
		if m := csClassRE.FindStringSubmatchIndex(raw); m != nil {
			add(raw[m[2]:m[3]], "class", i, m[2], raw)
			classDepth = braceDepth
			braceDepth += strings.Count(raw, "{") - strings.Count(raw, "}")
			continue
		}
		if m := csMethodRE.FindStringSubmatchIndex(raw); m != nil {
			name := raw[m[2]:m[3]]
			if !javaControlKeywords[name] {
				kind := "function"
				if braceDepth >= classDepth {
					kind = "method"
				}
				add(name, kind, i, m[2], raw)
				braceDepth += strings.Count(raw, "{") - strings.Count(raw, "}")
				continue
			}
		} else if !strings.Contains(trimmed, "(") {
			if m := csFieldRE.FindStringSubmatchIndex(raw); m != nil {
				add(raw[m[2]:m[3]], "global", i, m[2], raw)
			}
		}
		braceDepth += strings.Count(raw, "{") - strings.Count(raw, "}")
	}
}

var (
	csUsingRE  = mustRe(`^\s*using\s+(?:static\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*;`)
	csClassRE  = mustRe(`^\s*(?:(?:public|private|protected|internal|abstract|sealed|static|partial)\s+)*(?:class|struct|interface|enum|record)\s+([A-Za-z_][A-Za-z0-9_]*)`)
	csMethodRE = mustRe(`^\s*(?:(?:public|private|protected|internal|static|virtual|override|async|abstract|sealed|new)\s+)+[\w<>\[\], ?.]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^;]*\)`)
	csFieldRE  = mustRe(`^\s*(?:(?:public|private|protected|internal|static|readonly|const)\s+)+[\w<>\[\], ?.]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:=[^;]*)?;`)
)

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
