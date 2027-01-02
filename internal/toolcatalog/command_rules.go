package toolcatalog

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// Rule is one owner-editable dangerous-command rule. The database is the
// authority in the daemons; command_rules_seed.json only fills a new one.
type Rule struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`     // command | prefix | contains
	Pattern     string `json:"pattern"`  // command: name plus arguments, any order
	Category    string `json:"category"` // destructive | persistence
	Scope       string `json:"scope"`    // local | all (also payloads sent to the target)
	Description string `json:"description"`
	Enabled     bool   `json:"enabled"`
}

//go:embed command_rules_seed.json
var seedJSON []byte

// SeedRules returns a fresh copy of the shipped rules.
func SeedRules() []Rule {
	var out []Rule
	if err := json.Unmarshal(seedJSON, &out); err != nil {
		panic("toolcatalog: bad command_rules_seed.json: " + err.Error())
	}
	return out
}

var (
	rulesMu sync.RWMutex
	rules   = compileRules(SeedRules())
)

// SetRules replaces the active data rules.
func SetRules(r []Rule) {
	compiled := compileRules(r)
	rulesMu.Lock()
	rules = compiled
	rulesMu.Unlock()
}

// ValidateRule rejects rules that are malformed or would match almost anything.
func ValidateRule(r Rule) error {
	if !slices.Contains([]string{"command", "prefix", "contains"}, r.Kind) {
		return errors.New("kind must be command, prefix or contains")
	}
	if r.Category != "destructive" && r.Category != "persistence" {
		return errors.New("category must be destructive or persistence")
	}
	if r.Scope != "local" && r.Scope != "all" {
		return errors.New("scope must be local or all")
	}
	shortest := 2
	if r.Kind == "contains" {
		shortest = 3
	}
	if n := len(normalizeCommandText(r.Pattern)); n < shortest || n > 200 {
		return fmt.Errorf("pattern must be %d to 200 characters", shortest)
	}
	pattern := normalizeCommandText(r.Pattern)
	switch {
	case r.Kind == "command" && strings.ContainsAny(pattern, shellPunct):
		return errors.New("a command pattern cannot contain = : quotes or brackets; use contains")
	case r.Kind == "prefix" && strings.Contains(pattern, " "):
		return errors.New("a prefix pattern is a single word")
	case r.Category == "persistence" && r.Scope == "all":
		return errors.New("scope all applies to destructive rules only")
	}
	if r.Kind != "command" {
		for _, benign := range []string{"http://host/path?q=1", "https://host/", "content-type: application/json"} {
			if strings.Contains(benign, pattern) {
				return errors.New("pattern would block ordinary requests")
			}
		}
	}
	return nil
}

type guardRule struct {
	pattern, desc, category, scope string
	// match gets every token and the normalized command.
	match func(tokens []string, normalized string) bool
}

// rule matches a token whose basename is name and whose later tokens satisfy ok.
// ponytail: tokens are not split per shell segment (`a; b` is one list), so a
// later segment's argument can complete a rule. Fails closed.
func rule(name string, ok func(rest []string) bool) func([]string, string) bool {
	return func(tokens []string, _ string) bool {
		for i, tok := range tokens {
			if commandTokenBase(tok) == name && ok(tokens[i+1:]) {
				return true
			}
		}
		return false
	}
}

func compileRules(in []Rule) []guardRule {
	out := make([]guardRule, 0, len(in))
	for _, r := range in {
		pattern := normalizeCommandText(r.Pattern)
		if !r.Enabled || pattern == "" {
			continue
		}
		g := guardRule{pattern: r.Pattern, desc: r.Description, category: r.Category, scope: r.Scope}
		switch r.Kind {
		case "command":
			words := commandTokens(pattern)
			if len(words) == 0 {
				continue
			}
			args := words[1:]
			g.match = rule(commandTokenBase(words[0]), func(rest []string) bool { return nearArgs(rest, args) })
		case "prefix":
			g.match = func(tokens []string, _ string) bool {
				return slices.ContainsFunc(tokens, func(t string) bool { return strings.HasPrefix(commandTokenBase(t), pattern) })
			}
		default:
			g.match = func(_ []string, normalized string) bool { return containsWord(normalized, pattern) }
		}
		out = append(out, g)
	}
	return out
}

// nearArgs reports whether every arg follows the command closely enough to
// belong to it. Flags and the word after a flag do not use up the window, so
// `kubectl -n prod delete` matches but "the service did not stop" does not.
func nearArgs(rest, args []string) bool {
	window := 1
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			window++
		}
	}
	found := make(map[string]bool, len(args))
	used, afterFlag := 0, false
	for _, tok := range rest {
		flag := strings.HasPrefix(tok, "-")
		if !flag && !afterFlag {
			used++
		}
		afterFlag = flag
		if flag || used <= window {
			found[tok] = true
		}
	}
	return !slices.ContainsFunc(args, func(a string) bool { return !found[a] })
}

// containsWord is a substring match that does not stop halfway through a word:
// "drop user" matches "drop user bob" but not "drop users here".
func containsWord(s, p string) bool {
	letter := func(b byte) bool { return b >= 'a' && b <= 'z' }
	for i := 0; ; {
		j := strings.Index(s[i:], p)
		if j < 0 {
			return false
		}
		start, end := i+j, i+j+len(p)
		cut := letter(p[0]) && start > 0 && letter(s[start-1]) ||
			letter(p[len(p)-1]) && end < len(s) && letter(s[end])
		if !cut {
			return true
		}
		i = start + 1
	}
}

// logicRules need more than a word list, so they live in code and are shown
// read-only on the settings page.
var logicRules = []guardRule{
	{pattern: "rm -rf", desc: "Recursive + force file delete.", category: "destructive", scope: "all", match: rule("rm", recursiveForce)},
	{pattern: "remove-item -recurse", desc: "PowerShell recursive delete.", category: "destructive", scope: "local", match: rule("remove-item", anyArg(isRecurseFlag))},
	{pattern: "del /*", desc: "Windows del with any switch.", category: "destructive", scope: "local", match: rule("del", anyArg(hasPrefixArg("/")))},
	{pattern: "erase /*", desc: "Windows erase with any switch.", category: "destructive", scope: "local", match: rule("erase", anyArg(hasPrefixArg("/")))},
	{pattern: "reg delete", desc: "Deletes Windows registry keys.", category: "destructive", scope: "local", match: rule("reg", nextIs("delete"))},
	{pattern: "vssadmin delete", desc: "Deletes Volume Shadow Copies (ransomware precursor).", category: "destructive", scope: "local", match: rule("vssadmin", deleteSoon)},
	{pattern: "cipher /w", desc: "Windows free-space wipe.", category: "destructive", scope: "local", match: rule("cipher", anyArg(hasPrefixArg("/w")))},
	{pattern: "curl|sh, wget|bash, base64 -d|bash ...", desc: "Fetched or decoded payload piped into a bare shell.", category: "destructive", scope: "local", match: fetchedIntoShell},
	{pattern: "schtasks /create", desc: "Windows scheduled task creation.", category: "persistence", scope: "local", match: rule("schtasks", anyArg(isCreateFlag))},
	{pattern: "sc create", desc: "Windows service creation.", category: "persistence", scope: "local", match: rule("sc", nextIs("create"))},
	{pattern: "reg add ...\\run", desc: "Windows registry Run key: autostart persistence.", category: "persistence", scope: "local", match: rule("reg", runKeyAdd)},
}

// sqlRules need statement boundaries, which normalization removes, so they
// read the raw text.
var sqlRules = []struct {
	pattern, desc string
	stmt          *regexp.Regexp
	unlessWhere   bool
}{
	{"delete from (no where)", "SQL delete of every row.", regexp.MustCompile(`\bdelete\s+from\s+[\w."\[\]` + "`" + `]+\s*($|--|#|/\*|['")]|limit\b)`), true},
	{"update ... set (no where)", "SQL update of every row.", regexp.MustCompile(`\bupdate\s+\S+\s+set\s+\S+\s*=`), true},
	{"alter table ... drop", "SQL column or constraint removal.", regexp.MustCompile(`\balter\s+table\s+\S+\s+drop\b`), false},
}

var (
	whereClause = regexp.MustCompile(`\bwhere\b`)
	// A quoted value after "=" may hold ";" without ending the statement.
	quotedValue = regexp.MustCompile(`=\s*'[^']*'`)
)

func matchSQL(s string) (string, bool) {
	for _, stmt := range strings.Split(quotedValue.ReplaceAllString(strings.ToLower(s), "=''"), ";") {
		for _, r := range sqlRules {
			if r.stmt.MatchString(stmt) && !(r.unlessWhere && whereClause.MatchString(stmt)) {
				return r.pattern, true
			}
		}
	}
	return "", false
}

// matchRules returns the first matching rule of the category; allScope limits
// the search to rules that also apply to payloads sent to a target.
func matchRules(tokens []string, normalized, category string, allScope bool) (string, bool) {
	rulesMu.RLock()
	defer rulesMu.RUnlock()
	for _, set := range [][]guardRule{logicRules, rules} {
		for _, r := range set {
			if r.category == category && (!allScope || r.scope == "all") && r.match(tokens, normalized) {
				return r.pattern, true
			}
		}
	}
	return "", false
}

// shellPunct separates words in payloads such as JSON, PHP or query strings.
const shellPunct = "=:(){}[]\"'<>,$`"

var punctSpacer = func() *strings.Replacer {
	var pairs []string
	for _, c := range shellPunct {
		pairs = append(pairs, string(c), " ")
	}
	return strings.NewReplacer(pairs...)
}()

// percentDecode decodes every valid %XX and leaves stray percent signs alone,
// so one bad escape cannot hide the rest of a payload.
func percentDecode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '+':
			b.WriteByte(' ')
		case s[i] == '%' && i+2 < len(s):
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
			b.WriteByte('%')
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// MatchTargetPayload reports whether a value sent to the target would damage
// it. Only scope "all" rules apply; the URL-decoded form is checked too.
// ponytail: substring matching, so comment or encoding tricks can pass; network
// egress rules remain the containment layer.
func MatchTargetPayload(s string) (string, bool) {
	forms := []string{s}
	if decoded := percentDecode(s); decoded != s {
		forms = append(forms, decoded)
	}
	for _, f := range forms {
		if p, ok := matchSQL(f); ok {
			return p, true
		}
		// "&" and "|" stay visible to contains rules: "mode=drop&user=5" is
		// not "drop user".
		text := normalizeCommandText(strings.NewReplacer("&", "\u00a6", "|", "\u00a6").Replace(f))
		if p, ok := matchRules(commandTokens(punctSpacer.Replace(f)), text, "destructive", true); ok {
			return p, true
		}
		if matchesCustomDestructive(normalizeCommandText(f)) {
			return "PWNIX_EXTRA_DESTRUCTIVE_PATTERNS", true
		}
	}
	return "", false
}

// IsTargetNetworkMode reports whether a tool's payload reaches a target.
// Research traffic is excluded: searching for "drop table" damages nothing.
func IsTargetNetworkMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "gateway", "proxy", "cloud", "cloud_lab", "lab_isolated", "lab_windows", "l2_isolated":
		return true
	}
	return false
}

// IsLocalExecNetworkMode reports whether a tool executes on the operator's own
// host rather than sending its payload to a target.
func IsLocalExecNetworkMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "local", "offline", "none":
		return true
	}
	return false
}

// BlockedArgs returns the first argument value that would do damage where a
// tool of this network mode runs, and the rule it hit. String arrays are also
// checked joined, as argv. Owner pre-authorization is honoured.
func BlockedArgs(mode string, raw json.RawMessage) (value, rule string, blocked bool) {
	local := IsLocalExecNetworkMode(mode)
	if !local && !IsTargetNetworkMode(mode) {
		return "", "", false
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return "", "", false
	}
	check := func(x string) bool {
		var name string
		var hit bool
		if local {
			name, hit = matchLocal(x)
		} else {
			name, hit = MatchTargetPayload(x)
		}
		if hit && !IsOwnerAuthorizedCommand(x) {
			value, rule, blocked = x, name, true
		}
		return blocked
	}
	var walk func(any) bool
	walk = func(n any) bool {
		switch x := n.(type) {
		case string:
			return check(x)
		case map[string]any:
			for _, c := range x {
				if walk(c) {
					return true
				}
			}
		case []any:
			words := make([]string, 0, len(x))
			for _, c := range x {
				if walk(c) {
					return true
				}
				if w, ok := c.(string); ok {
					words = append(words, w)
				}
			}
			return len(words) > 1 && check(strings.Join(words, " "))
		}
		return false
	}
	walk(v)
	return value, rule, blocked
}

func anyArg(ok func(string) bool) func([]string) bool {
	return func(rest []string) bool { return slices.ContainsFunc(rest, ok) }
}

func hasPrefixArg(p string) func(string) bool {
	return func(a string) bool { return strings.HasPrefix(a, p) }
}

func nextIs(want string) func([]string) bool {
	return func(rest []string) bool { return len(rest) > 0 && commandTokenBase(rest[0]) == want }
}

func recursiveForce(rest []string) bool {
	seenR, seenF := false, false
	for _, flag := range rest {
		if !strings.HasPrefix(flag, "-") {
			continue
		}
		if name, long := strings.CutPrefix(flag, "--"); long {
			seenR = seenR || strings.HasPrefix(name, "recursive")
			seenF = seenF || strings.HasPrefix(name, "force")
			continue
		}
		seenR = seenR || strings.Contains(flag, "r")
		seenF = seenF || strings.Contains(flag, "f")
	}
	return seenR && seenF
}

func isRecurseFlag(a string) bool {
	a = strings.TrimPrefix(strings.TrimPrefix(a, "-"), "--")
	return strings.HasPrefix(a, "recurse") || a == "r" || a == "rf"
}

func deleteSoon(rest []string) bool {
	return slices.ContainsFunc(rest[:min(2, len(rest))], func(a string) bool { return commandTokenBase(a) == "delete" })
}

func isCreateFlag(a string) bool {
	a = commandTokenBase(a)
	return a == "/create" || a == "-create"
}

func runKeyAdd(rest []string) bool {
	return nextIs("add")(rest) && slices.ContainsFunc(rest[1:], func(a string) bool { return strings.Contains(a, `\run`) })
}

// fetchedIntoShell flags a fetched or decoded payload piped into a bare shell
// interpreter (curl|sh, base64 -d|bash).
func fetchedIntoShell(tokens []string, _ string) bool {
	payloadSource, bareShell := false, false
	for i, tok := range tokens {
		switch commandTokenBase(tok) {
		case "curl", "wget", "fetch", "base64", "xxd", "openssl", "uudecode", "certutil":
			payloadSource = true
		case "sh", "bash", "zsh", "dash", "ksh":
			if !shellHasScriptArg(tokens, i) {
				bareShell = true
			}
		}
	}
	return payloadSource && bareShell
}
