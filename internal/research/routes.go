package research

import (
	"regexp"
	"strings"
	"unicode"
)

const (
	maxRoutesPerFile      = 1000
	maxRoutePathRune      = 256
	maxRouteHandlerRune   = 160
	maxRouteLookaheadLine = 6
)

// ExtractedRoute is one lexical/heuristic route candidate.
type ExtractedRoute struct {
	Method       string
	Path         string
	Handler      string
	Line         int
	AuthRequired bool
}

// ExtractRoutes extracts framework-style route declarations for the supported
// languages. All results carry heuristic metadata when persisted by the
// indexer; auth_required is a name-based heuristic only.
func ExtractRoutes(language, content string) []ExtractedRoute {
	lines := splitSourceLines(content)
	out := []ExtractedRoute{}
	seen := map[string]bool{}
	add := func(method, routePath, handler string, line int, window string) {
		method = strings.ToUpper(strings.TrimSpace(method))
		if method == "" {
			method = "ANY"
		}
		routePath = strings.TrimSpace(cleanRouteText(routePath))
		if routePath == "" || strings.ContainsAny(routePath, "\x00\r\n") {
			return
		}
		routePath = truncateRunes(routePath, maxRoutePathRune)
		handler = truncateRunes(cleanRouteText(handler), maxRouteHandlerRune)
		if handler == "" {
			handler = "anonymous"
		}
		if len(out) >= maxRoutesPerFile {
			return
		}
		key := method + "|" + routePath + "|" + handler + "|" + itoa(line)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, ExtractedRoute{
			Method:       method,
			Path:         routePath,
			Handler:      handler,
			Line:         line,
			AuthRequired: routeAuthHeuristic(window + " " + handler),
		})
	}
	switch language {
	case LangGo:
		extractGoRoutes(lines, add)
	case LangPython:
		extractPythonRoutes(lines, add)
	case LangJavaScript, LangTypeScript:
		extractJSRoutes(lines, add)
	case LangJava:
		extractJavaRoutes(lines, add)
	case LangPHP:
		extractPHPRoutes(lines, add)
	case LangRuby:
		extractRubyRoutes(lines, add)
	default:
		return []ExtractedRoute{}
	}
	return out
}

func cleanRouteText(s string) string {
	s = strings.ToValidUTF8(s, " ")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == 0 || r == 0x7f || unicode.IsControl(r) {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func routeAuthHeuristic(text string) bool {
	lower := strings.ToLower(text)
	for _, needle := range []string{"auth", "login", "token", "require", "permission", "role"} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func routeWindow(lines []string, i int) string {
	end := i + maxRouteLookaheadLine
	if end > len(lines) {
		end = len(lines)
	}
	return strings.Join(lines[i:end], "\n")
}

func nextPythonHandler(lines []string, i int) (string, int) {
	for j := i + 1; j < len(lines) && j <= i+maxRouteLookaheadLine; j++ {
		trimmed := strings.TrimSpace(lines[j])
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "@") {
			continue
		}
		if m := pyRouteHandlerRE.FindStringSubmatchIndex(lines[j]); m != nil {
			return lines[j][m[2]:m[3]], j
		}
		if strings.HasPrefix(trimmed, "def ") || strings.HasPrefix(trimmed, "async def ") {
			break
		}
	}
	return "anonymous", i
}

func nextJavaHandler(lines []string, i int) (string, int) {
	for j := i + 1; j < len(lines) && j <= i+maxRouteLookaheadLine; j++ {
		trimmed := strings.TrimSpace(lines[j])
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "@") || strings.HasPrefix(trimmed, "*") || strings.HasPrefix(trimmed, "/*") {
			continue
		}
		if m := javaRouteHandlerRE.FindStringSubmatchIndex(lines[j]); m != nil {
			return lines[j][m[2]:m[3]], j
		}
		if strings.Contains(trimmed, "class ") || strings.Contains(trimmed, "interface ") {
			break
		}
	}
	return "anonymous", i
}

// cleanRouteHandler extracts the concrete handler identifier from a handler
// expression, unwrapping simple middleware wrappers such as
// RequireAuth(GetUser) and picking the final handler in a comma-separated
// Express middleware chain.
func cleanRouteHandler(expr string) string {
	s := strings.TrimSpace(expr)
	if s == "" {
		return "anonymous"
	}
	if idx := strings.Index(s, "->"); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	s = strings.TrimRight(s, ");, \t")
	s = strings.TrimSpace(s)
	if s == "" {
		return "anonymous"
	}
	trimmed := strings.Trim(s, `"'`)
	if strings.Contains(trimmed, "@") && !strings.ContainsAny(trimmed, " (),[]") {
		return trimmed
	}
	if strings.Contains(trimmed, "#") && !strings.ContainsAny(trimmed, " (),[]") {
		return trimmed
	}
	if strings.HasPrefix(s, "[") {
		// PHP array callable: [Controller::class, 'method'].
		classMatch := phpClassConstRE.FindStringSubmatch(s)
		methodMatch := phpQuotedMethodRE.FindStringSubmatch(s)
		if len(classMatch) >= 2 && len(methodMatch) >= 2 {
			return classMatch[1] + "@" + methodMatch[1]
		}
	}
	if strings.HasPrefix(s, "(") || strings.Contains(s, "=>") ||
		strings.HasPrefix(s, "function") || strings.HasPrefix(s, "fn") ||
		strings.HasPrefix(s, "async") || strings.HasPrefix(s, "func(") {
		return "anonymous"
	}
	// For middleware lists, the last comma-separated segment is the handler.
	parts := strings.Split(s, ",")
	s = strings.TrimSpace(parts[len(parts)-1])
	if strings.HasPrefix(s, "(") || strings.Contains(s, "=>") {
		return "anonymous"
	}
	idents := routeIdentRE.FindAllString(s, -1)
	if len(idents) == 0 {
		return "anonymous"
	}
	for i := len(idents) - 1; i >= 0; i-- {
		candidate := idents[i]
		if !routeKeywordSet[candidate] {
			return candidate
		}
	}
	return "anonymous"
}

var routeKeywordSet = map[string]bool{
	"func": true, "function": true, "async": true, "await": true, "return": true,
	"new": true, "req": true, "res": true, "next": true, "w": true, "r": true,
	"true": true, "false": true, "nil": true, "null": true,
}

var (
	routeIdentRE       = regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]*`)
	phpClassConstRE    = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_\\]*)::class`)
	phpQuotedMethodRE  = regexp.MustCompile(`,\s*["']([A-Za-z_][A-Za-z0-9_]*)["']`)
	pyRouteHandlerRE   = mustRe(`^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	javaRouteHandlerRE = mustRe(`^\s*(?:(?:public|private|protected|static|final|abstract|synchronized|native|default)\s+)+[\w<>\[\], ?.]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
)

// --- Go -------------------------------------------------------------------

var (
	goRouteMethodRE = mustRe(`\b(?:[A-Za-z_][A-Za-z0-9_.]*\.)?(Get|Post|Put|Delete|Patch|Head|Options|Any|GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|ANY)\s*\(\s*"([^"]+)"\s*,\s*(.*)$`)
	goRouteHandleRE = mustRe(`\b(?:[A-Za-z_][A-Za-z0-9_.]*\.)?(?:HandleFunc|Handle)\s*\(\s*"([^"]+)"\s*,\s*(.*)$`)
)

func extractGoRoutes(lines []string, add func(method, routePath, handler string, line int, window string)) {
	for i, raw := range lines {
		if loc := goRouteMethodRE.FindStringSubmatchIndex(raw); loc != nil {
			method := raw[loc[2]:loc[3]]
			routePath := raw[loc[4]:loc[5]]
			rest := raw[loc[6]:]
			if parsedMethod, parsedPath, ok := splitGoMethodPath(routePath); ok {
				method, routePath = parsedMethod, parsedPath
			}
			add(method, routePath, cleanRouteHandler(rest), i+1, raw)
			continue
		}
		if loc := goRouteHandleRE.FindStringSubmatchIndex(raw); loc != nil {
			routePath := raw[loc[2]:loc[3]]
			rest := raw[loc[4]:]
			method := "GET"
			if parsedMethod, parsedPath, ok := splitGoMethodPath(routePath); ok {
				method, routePath = parsedMethod, parsedPath
			}
			add(method, routePath, cleanRouteHandler(rest), i+1, raw)
		}
	}
}

func splitGoMethodPath(raw string) (method, routePath string, ok bool) {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) == 2 && strings.HasPrefix(fields[1], "/") {
		m := strings.ToUpper(fields[0])
		switch m {
		case "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS":
			return m, fields[1], true
		}
	}
	return "", "", false
}

// --- Python ---------------------------------------------------------------

var (
	pyRouteRE       = mustRe(`^\s*@\s*([A-Za-z_][A-Za-z0-9_.]*)\.(route|get|post|put|patch|delete|api_route)\s*\(\s*["']([^"']+)["'](.*)$`)
	pyMethodsRE     = mustRe(`methods\s*=\s*\[([^\]]*)\]`)
	pyMethodTokenRE = regexp.MustCompile(`["']([A-Za-z]+)["']`)
)

func extractPythonRoutes(lines []string, add func(method, routePath, handler string, line int, window string)) {
	for i, raw := range lines {
		loc := pyRouteRE.FindStringSubmatchIndex(raw)
		if loc == nil {
			continue
		}
		kind := raw[loc[4]:loc[5]]
		routePath := raw[loc[6]:loc[7]]
		rest := raw[loc[8]:]
		handler, handlerIdx := nextPythonHandler(lines, i)
		window := strings.Join(lines[i:handlerIdx+1], "\n")
		if kind == "route" || kind == "api_route" {
			methods := []string{}
			if mm := pyMethodsRE.FindStringSubmatchIndex(rest); mm != nil {
				listText := rest[mm[2]:mm[3]]
				for _, tok := range pyMethodTokenRE.FindAllStringSubmatch(listText, -1) {
					if len(tok) > 1 {
						methods = appendUnique(methods, strings.ToUpper(tok[1]))
					}
				}
			}
			if len(methods) == 0 {
				methods = []string{"GET"}
			}
			for _, method := range methods {
				add(method, routePath, handler, i+1, window)
			}
			continue
		}
		add(strings.ToUpper(kind), routePath, handler, i+1, window)
	}
}

func appendUnique(list []string, value string) []string {
	for _, existing := range list {
		if existing == value {
			return list
		}
	}
	return append(list, value)
}

// --- JavaScript / TypeScript ---------------------------------------------

var jsRouteRE = mustRe("\\b[A-Za-z_$][A-Za-z0-9_$]*\\.(get|post|put|patch|delete|all|use)\\s*\\(\\s*[\"'`]([^\"'`]+)[\"'`]\\s*,\\s*(.*)$")

func extractJSRoutes(lines []string, add func(method, routePath, handler string, line int, window string)) {
	for i, raw := range lines {
		loc := jsRouteRE.FindStringSubmatchIndex(raw)
		if loc == nil {
			continue
		}
		kind := strings.ToLower(raw[loc[2]:loc[3]])
		method := strings.ToUpper(kind)
		if kind == "all" || kind == "use" {
			method = "ANY"
		}
		routePath := raw[loc[4]:loc[5]]
		rest := raw[loc[6]:]
		add(method, routePath, cleanRouteHandler(rest), i+1, raw)
	}
}

// --- Java Spring ----------------------------------------------------------

var (
	javaRouteRE   = mustRe(`^\s*@(GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping)\b(.*)$`)
	javaStrRE     = regexp.MustCompile(`"([^"]*)"`)
	javaMethodRE2 = regexp.MustCompile(`RequestMethod\.(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE)|method\s*=\s*"(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE)"`)
)

func extractJavaRoutes(lines []string, add func(method, routePath, handler string, line int, window string)) {
	for i, raw := range lines {
		loc := javaRouteRE.FindStringSubmatchIndex(raw)
		if loc == nil {
			continue
		}
		annotation := raw[loc[2]:loc[3]]
		args := raw[loc[4]:]
		handler, handlerIdx := nextJavaHandler(lines, i)
		window := strings.Join(lines[i:handlerIdx+1], "\n")
		paths := []string{}
		for _, m := range javaStrRE.FindAllStringSubmatch(args, -1) {
			if len(m) > 1 && strings.HasPrefix(strings.TrimSpace(m[1]), "/") {
				paths = appendUnique(paths, strings.TrimSpace(m[1]))
			}
		}
		if len(paths) == 0 {
			paths = []string{"/"}
		}
		methods := []string{}
		switch annotation {
		case "GetMapping":
			methods = []string{"GET"}
		case "PostMapping":
			methods = []string{"POST"}
		case "PutMapping":
			methods = []string{"PUT"}
		case "DeleteMapping":
			methods = []string{"DELETE"}
		case "PatchMapping":
			methods = []string{"PATCH"}
		case "RequestMapping":
			for _, m := range javaMethodRE2.FindAllStringSubmatch(args, -1) {
				for _, candidate := range m[1:] {
					if candidate != "" {
						methods = appendUnique(methods, strings.ToUpper(candidate))
					}
				}
			}
			if len(methods) == 0 {
				methods = []string{"ANY"}
			}
		}
		for _, routePath := range paths {
			for _, method := range methods {
				add(method, routePath, handler, i+1, window)
			}
		}
	}
}

// --- PHP ------------------------------------------------------------------

var phpRouteRE = mustRe(`\bRoute::(get|post|put|patch|delete|any|options)\s*\(\s*["']([^"']+)["']\s*,\s*(.*)$`)

func extractPHPRoutes(lines []string, add func(method, routePath, handler string, line int, window string)) {
	for i, raw := range lines {
		loc := phpRouteRE.FindStringSubmatchIndex(raw)
		if loc == nil {
			continue
		}
		kind := strings.ToLower(raw[loc[2]:loc[3]])
		method := strings.ToUpper(kind)
		if kind == "any" {
			method = "ANY"
		}
		routePath := raw[loc[4]:loc[5]]
		rest := raw[loc[6]:]
		add(method, routePath, cleanRouteHandler(rest), i+1, raw)
	}
}

// --- Ruby / Rails ---------------------------------------------------------

var (
	rubyRouteRE = mustRe(`^\s*(get|post|put|patch|delete)\s+["']([^"']+)["'](.*)$`)
	rubyToRE    = mustRe(`(?:to:\s*|=>\s*)["']([^"']+)["']`)
	rubyRootRE  = mustRe(`^\s*root\s+["']([^"']+)["']`)
)

func extractRubyRoutes(lines []string, add func(method, routePath, handler string, line int, window string)) {
	for i, raw := range lines {
		if loc := rubyRouteRE.FindStringSubmatchIndex(raw); loc != nil {
			method := strings.ToUpper(raw[loc[2]:loc[3]])
			routePath := raw[loc[4]:loc[5]]
			rest := raw[loc[6]:]
			handler := "anonymous"
			if m := rubyToRE.FindStringSubmatch(rest); len(m) >= 2 {
				handler = m[1]
			} else if idx := strings.Index(rest, "to:"); idx >= 0 {
				handler = strings.Trim(strings.TrimSpace(rest[idx+3:]), `:"'`)
				if sp := strings.IndexAny(handler, " ,"); sp >= 0 {
					handler = handler[:sp]
				}
			}
			add(method, routePath, handler, i+1, raw)
			continue
		}
		if loc := rubyRootRE.FindStringSubmatchIndex(raw); loc != nil {
			add("GET", "/", raw[loc[2]:loc[3]], i+1, raw)
		}
	}
}
