package toolcatalog

import (
	"strings"
	"sync"
	"unicode"
)

var (
	customDestructiveMu       sync.RWMutex
	customDestructivePatterns []string
)

// SetCustomDestructivePatterns replaces the operator-supplied list of extra
// dangerous command patterns. This is the single, flexible place to extend the
// guard with new dangerous commands (database DROPs, custom teardown tools,
// cluster/infra destroyers, ...) without a code change. Each pattern is matched
// case-insensitively as a normalized substring against every classified command;
// any match escalates the command to "destructive" (which then requires the
// stronger approval path). Write patterns in plain form — "drop table",
// "rm -rf", "flushall", "terraform destroy" — they are normalized like commands,
// so whitespace, case, control and zero-width characters do not matter. Passing
// nil or an empty slice clears the list.
func SetCustomDestructivePatterns(patterns []string) {
	normalized := make([]string, 0, len(patterns))
	for _, p := range patterns {
		if n := normalizeCommandText(p); n != "" {
			normalized = append(normalized, n)
		}
	}
	customDestructiveMu.Lock()
	customDestructivePatterns = normalized
	customDestructiveMu.Unlock()
}

func matchesCustomDestructive(normalized string) bool {
	customDestructiveMu.RLock()
	defer customDestructiveMu.RUnlock()
	for _, p := range customDestructivePatterns {
		if strings.Contains(normalized, p) {
			return true
		}
	}
	return false
}

var (
	ownerAuthorizedMu       sync.RWMutex
	ownerAuthorizedPatterns []string
)

// SetOwnerAuthorizedDestructive sets the owner's standing pre-authorization list
// for otherwise-blocked destructive commands, used when the owner runs fully
// autonomously. It is deterministic and owner-set in advance — the LLM can never
// extend it — so an injected agent cannot authorize its own destruction: only a
// command that both classifies destructive AND matches an owner-authorized
// pattern is permitted (see IsOwnerAuthorizedCommand). Patterns are normalized
// like commands; nil/empty clears the list (back to hard-deny for all
// destructive commands).
func SetOwnerAuthorizedDestructive(patterns []string) {
	normalized := make([]string, 0, len(patterns))
	for _, p := range patterns {
		if n := normalizeCommandText(p); n != "" {
			normalized = append(normalized, n)
		}
	}
	ownerAuthorizedMu.Lock()
	ownerAuthorizedPatterns = normalized
	ownerAuthorizedMu.Unlock()
}

// IsOwnerAuthorizedCommand reports whether the command matches the owner's
// standing pre-authorization list. Returns false when the list is empty, so the
// default remains hard-deny.
func IsOwnerAuthorizedCommand(command string) bool {
	normalized := normalizeCommandText(command)
	if normalized == "" {
		return false
	}
	ownerAuthorizedMu.RLock()
	defer ownerAuthorizedMu.RUnlock()
	for _, p := range ownerAuthorizedPatterns {
		if strings.Contains(normalized, p) {
			return true
		}
	}
	return false
}

// ClassifyCommand applies the shared U2 command classifier to a manifest
// command/script argument. It returns "destructive", "persistence" or
// "remote_exec" and is case-insensitive; Unicode whitespace, control
// characters and zero-width format characters are normalized so trivial
// obfuscation cannot change the classification. Destructive matches take
// precedence over persistence (fail-closed policy escalation).
func ClassifyCommand(s string) string {
	normalized := normalizeCommandText(s)
	tokens := commandTokens(s)
	if len(tokens) == 0 {
		return "remote_exec"
	}
	if _, ok := matchLocal(s); ok {
		return "destructive"
	}
	if _, ok := matchRules(tokens, normalized, "persistence", false); ok {
		return "persistence"
	}
	return "remote_exec"
}

// matchLocal returns the rule that makes a command destructive on our hosts.
func matchLocal(s string) (string, bool) {
	if p, ok := matchSQL(s); ok {
		return p, true
	}
	normalized := normalizeCommandText(s)
	if p, ok := matchRules(commandTokens(s), normalized, "destructive", false); ok {
		return p, true
	}
	if matchesCustomDestructive(normalized) {
		return "PWNIX_EXTRA_DESTRUCTIVE_PATTERNS", true
	}
	return "", false
}

// shellHasScriptArg reports whether the shell token at index i is followed by a
// non-flag argument (a script file or command), meaning it is NOT reading piped
// stdin. A bare shell with no such argument executes whatever is piped in.
func shellHasScriptArg(tokens []string, i int) bool {
	for j := i + 1; j < len(tokens); j++ {
		if strings.HasPrefix(tokens[j], "-") {
			continue
		}
		return true
	}
	return false
}

func normalizeCommandText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	for _, r := range s {
		if unicode.Is(unicode.Cf, r) {
			// Strip zero-width/joiners/bidi format characters that can split
			// keywords visually without changing their letters.
			continue
		}
		if unicode.IsControl(r) || unicode.IsSpace(r) || r == ';' || r == '&' || r == '|' {
			if !lastSpace && b.Len() > 0 {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		b.WriteRune(unicode.ToLower(r))
		lastSpace = false
	}
	return strings.TrimSpace(b.String())
}

func commandTokens(s string) []string {
	// Command substitution starts a new command.
	raw := strings.Fields(strings.NewReplacer("$(", " ", "`", " ").Replace(normalizeCommandText(s)))
	out := make([]string, 0, len(raw))
	for _, tok := range raw {
		tok = strings.Trim(tok, "\"'`()[]{}")
		if tok == "" {
			continue
		}
		out = append(out, tok)
	}
	return out
}

func commandTokenBase(tok string) string {
	tok = strings.Trim(tok, "\"'`")
	// Path-qualified invocations must classify by basename, including
	// Windows drive/backslash paths and POSIX multi-component paths. A single
	// leading slash can also be a Windows-style flag (/create), so only strip
	// when a separator appears after the first character.
	if idx := strings.LastIndexAny(tok, `/\`); idx > 0 {
		tok = tok[idx+1:]
	}
	tok = strings.TrimSuffix(tok, ".exe")
	return tok
}
