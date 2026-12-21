package research

import (
	"regexp"
	"strings"
)

const (
	maxSinksPerFile  = 5000
	maxSinksPerAsset = 5000
)

// ExtractedSink is one heuristic sink match. Only a hash of the normalized
// source line is retained; raw source text is never stored in the sink row.
type ExtractedSink struct {
	Kind        string
	Line        int
	SnippetHash string
}

type sinkRule struct {
	kind string
	re   *regexp.Regexp
}

var sinkKindOrder = []string{
	"sql", "command", "path", "template", "deserialize", "ssrf", "crypto", "eval",
}

var sinkRules = []sinkRule{
	// SQL
	{kind: "sql", re: mustRe(`\b(?:Query|QueryRow|QueryContext|QueryRowContext|Exec|ExecContext)\s*\(`)},
	{kind: "sql", re: mustRe(`(?:^|[^A-Za-z0-9_.])Raw\s*\(`)},
	{kind: "sql", re: mustRe(`\.raw\s*\(`)},
	{kind: "sql", re: mustRe(`\bexecute\s*\(`)},
	{kind: "sql", re: mustRe(`\bquery\s*\(`)},
	{kind: "sql", re: mustRe(`\bmysqli_query\s*\(`)},
	{kind: "sql", re: mustRe(`\bcreateStatement\s*\(`)},
	{kind: "sql", re: mustRe(`\bprepareStatement\s*\(`)},
	// Command execution
	{kind: "command", re: mustRe(`\bexec\.Command(?:Context)?\s*\(`)},
	{kind: "command", re: mustRe(`\bos\.(?:Exec|StartProcess)\s*\(`)},
	{kind: "command", re: mustRe(`\bos\.system\s*\(`)},
	{kind: "command", re: mustRe(`\bsystem\s*\(`)},
	{kind: "command", re: mustRe(`\bpopen\s*\(`)},
	{kind: "command", re: mustRe(`\bproc_open\s*\(`)},
	{kind: "command", re: mustRe(`\bshell_exec\s*\(`)},
	{kind: "command", re: mustRe(`\bpassthru\s*\(`)},
	{kind: "command", re: mustRe(`\bsubprocess\.(?:Popen|run|call|check_output|check_call)\s*\(`)},
	{kind: "command", re: mustRe(`\bchild_process\.(?:exec|spawn|execSync|spawnSync)\s*\(`)},
	{kind: "command", re: mustRe(`\bRuntime\.getRuntime\(\)\.exec\s*\(`)},
	{kind: "command", re: mustRe(`\bProcessBuilder\s*\(`)},
	{kind: "command", re: mustRe(`\bexecSync\s*\(`)},
	{kind: "command", re: mustRe(`\bspawnSync\s*\(`)},
	// Path / file access
	{kind: "path", re: mustRe(`\bos\.(?:Open|OpenFile|ReadFile|WriteFile|Remove|RemoveAll)\s*\(`)},
	{kind: "path", re: mustRe(`\bioutil\.(?:ReadFile|WriteFile|ReadDir)\s*\(`)},
	{kind: "path", re: mustRe(`\bfopen\s*\(`)},
	{kind: "path", re: mustRe(`\bfile_get_contents\s*\(`)},
	{kind: "path", re: mustRe(`\bfile_put_contents\s*\(`)},
	{kind: "path", re: mustRe(`\breadfile\s*\(`)},
	{kind: "path", re: mustRe(`(?:^|[^A-Za-z0-9_.])open\s*\(`)},
	{kind: "path", re: mustRe(`\bfs\.(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream)\s*\(`)},
	{kind: "path", re: mustRe(`\bFiles\.(?:readString|readAllBytes|writeString|newInputStream)\s*\(`)},
	{kind: "path", re: mustRe(`\bFileInputStream\s*\(`)},
	{kind: "path", re: mustRe(`\bFileOutputStream\s*\(`)},
	{kind: "path", re: mustRe(`\bFile\.(?:open|read|write|delete)\s*\(`)},
	{kind: "path", re: mustRe(`\bFile::open\s*\(`)},
	{kind: "path", re: mustRe(`\bFile\.ReadAll(?:Text|Bytes|Lines)\s*\(`)},
	{kind: "path", re: mustRe(`\.read_text\s*\(`)},
	{kind: "path", re: mustRe(`\.write_text\s*\(`)},
	// Template rendering
	{kind: "template", re: mustRe(`\brender_template(?:_string)?\s*\(`)},
	{kind: "template", re: mustRe(`\btemplate\.(?:New|Must|ParseFiles|ParseGlob)\s*\(`)},
	{kind: "template", re: mustRe(`\bTemplate\s*\(`)},
	{kind: "template", re: mustRe(`\bejs\.(?:render|compile)\s*\(`)},
	{kind: "template", re: mustRe(`\bhandlebars\.(?:compile|render)\s*\(`)},
	{kind: "template", re: mustRe(`\bMustache\.(?:render|to_html)\s*\(`)},
	// Deserialization
	{kind: "deserialize", re: mustRe(`\bpickle\.loads?\s*\(`)},
	{kind: "deserialize", re: mustRe(`\byaml\.(?:load|unsafe_load|load_all)\s*\(`)},
	{kind: "deserialize", re: mustRe(`\bjsonpickle\.decode\s*\(`)},
	{kind: "deserialize", re: mustRe(`\bunserialize\s*\(`)},
	{kind: "deserialize", re: mustRe(`\bObjectInputStream\s*\(`)},
	{kind: "deserialize", re: mustRe(`\breadObject\s*\(`)},
	{kind: "deserialize", re: mustRe(`\bBinaryFormatter\s*\(`)},
	{kind: "deserialize", re: mustRe(`\bMarshal\.load\s*\(`)},
	{kind: "deserialize", re: mustRe(`\bdeserialize\s*\(`)},
	// SSRF / outbound HTTP
	{kind: "ssrf", re: mustRe(`\bhttp\.(?:Get|Post|Head|NewRequest|NewRequestWithContext)\s*\(`)},
	{kind: "ssrf", re: mustRe(`\b(?:client|httpClient)\.Do\s*\(`)},
	{kind: "ssrf", re: mustRe(`(?:^|[^A-Za-z0-9_.])fetch\s*\(`)},
	{kind: "ssrf", re: mustRe(`\baxios\.(?:get|post|put|delete|request)\s*\(`)},
	{kind: "ssrf", re: mustRe(`\brequests\.(?:get|post|put|delete|request)\s*\(`)},
	{kind: "ssrf", re: mustRe(`\burllib\.request\.urlopen\s*\(`)},
	{kind: "ssrf", re: mustRe(`\burlopen\s*\(`)},
	{kind: "ssrf", re: mustRe(`\bcurl_exec\s*\(`)},
	{kind: "ssrf", re: mustRe(`\bRestTemplate\b`)},
	// Weak crypto
	{kind: "crypto", re: mustRe(`(?i)\bmd5\b`)},
	{kind: "crypto", re: mustRe(`(?i)\bsha1\b`)},
	{kind: "crypto", re: mustRe(`(?i)\b3des\b`)},
	{kind: "crypto", re: mustRe(`(?i)\bdes\b`)},
	{kind: "crypto", re: mustRe(`(?i)\brc4\b`)},
	{kind: "crypto", re: mustRe(`(?i)\bECB\b`)},
	{kind: "crypto", re: mustRe(`\bcrypto/(?:md5|sha1|des|rc4)\b`)},
	{kind: "crypto", re: mustRe(`\bhashlib\.(?:md5|sha1)\s*\(`)},
	{kind: "crypto", re: mustRe(`\bcreateHash\(\s*["'](?:md5|sha1)["']`)},
	{kind: "crypto", re: mustRe(`\bCipher\.getInstance\(\s*["'](?:DES|RC4|AES/ECB)`)},
	// Eval / dynamic code
	{kind: "eval", re: mustRe(`(?:^|[^A-Za-z0-9_.])eval\s*\(`)},
	{kind: "eval", re: mustRe(`(?:^|[^A-Za-z0-9_.])exec\s*\(`)},
	{kind: "eval", re: mustRe(`\bnew\s+Function\s*\(`)},
}

// ExtractSinks performs bounded heuristic API matching for the eight sink
// kinds. SnippetHash is sha256 of the trimmed line; raw text is not returned.
func ExtractSinks(language, content string) []ExtractedSink {
	if language == LangOther {
		return []ExtractedSink{}
	}
	lines := splitSourceLines(content)
	out := []ExtractedSink{}
	for lineIdx, raw := range lines {
		normalized := normalizeSinkLine(raw)
		if normalized == "" || len(out) >= maxSinksPerFile {
			continue
		}
		found := map[string]bool{}
		for _, rule := range sinkRules {
			if found[rule.kind] {
				continue
			}
			for _, loc := range rule.re.FindAllStringIndex(raw, -1) {
				if loc == nil || len(loc) < 2 {
					continue
				}
				// Ignore r.URL.Query() style false positives for SQL sinks.
				if rule.kind == "sql" && strings.HasSuffix(strings.ToLower(raw[:minInt(loc[0], len(raw))]), "url.") {
					continue
				}
				found[rule.kind] = true
				break
			}
		}
		if len(found) == 0 {
			continue
		}
		snippetHash := sha256String(normalized)
		for _, kind := range sinkKindOrder {
			if !found[kind] {
				continue
			}
			out = append(out, ExtractedSink{Kind: kind, Line: lineIdx + 1, SnippetHash: snippetHash})
			if len(out) >= maxSinksPerFile {
				break
			}
		}
	}
	return out
}

func normalizeSinkLine(line string) string {
	line = strings.TrimRight(line, "\r\n")
	return strings.TrimSpace(line)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
