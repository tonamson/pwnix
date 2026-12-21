package research

import (
	"path"
	"strings"
)

// Language identifiers used by the deterministic source indexer.
const (
	LangGo         = "go"
	LangPython     = "python"
	LangJavaScript = "javascript"
	LangTypeScript = "typescript"
	LangC          = "c"
	LangCPP        = "cpp"
	LangJava       = "java"
	LangPHP        = "php"
	LangRuby       = "ruby"
	LangRust       = "rust"
	LangCSharp     = "csharp"
	LangOther      = "other"
)

// DetectLanguage classifies a source file by extension and, when the
// extension is unknown, by a bounded shebang line. Unknown files are
// reported as "other" and produce no symbols/routes/sinks.
func DetectLanguage(filePath, content string) string {
	base := strings.ToLower(path.Base(strings.ReplaceAll(filePath, `\`, "/")))
	ext := strings.ToLower(path.Ext(base))
	switch ext {
	case ".go":
		return LangGo
	case ".py", ".pyw":
		return LangPython
	case ".js", ".jsx", ".mjs", ".cjs":
		return LangJavaScript
	case ".ts", ".tsx", ".mts", ".cts":
		return LangTypeScript
	case ".c", ".h":
		return LangC
	case ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx":
		return LangCPP
	case ".java":
		return LangJava
	case ".php", ".phtml":
		return LangPHP
	case ".rb", ".rake", ".gemspec":
		return LangRuby
	case ".rs":
		return LangRust
	case ".cs":
		return LangCSharp
	}
	if strings.HasPrefix(content, "#!") {
		line := content
		if i := strings.IndexAny(line, "\r\n"); i >= 0 {
			line = line[:i]
		}
		lower := strings.ToLower(strings.TrimSpace(line))
		switch {
		case strings.Contains(lower, "python"):
			return LangPython
		case strings.Contains(lower, "ts-node") || strings.Contains(lower, "typescript"):
			return LangTypeScript
		case strings.Contains(lower, "node") || strings.Contains(lower, "deno"):
			return LangJavaScript
		case strings.Contains(lower, "ruby"):
			return LangRuby
		case strings.Contains(lower, "php"):
			return LangPHP
		case strings.Contains(lower, "rust"):
			return LangRust
		}
	}
	return LangOther
}

// splitSourceLines normalizes CRLF/CR to LF and returns lines without a
// trailing empty element introduced solely by a final newline.
func splitSourceLines(content string) []string {
	content = strings.ReplaceAll(content, "\r\n", "\n")
	content = strings.ReplaceAll(content, "\r", "\n")
	lines := strings.Split(content, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}
