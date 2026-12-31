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
	if isDestructiveTokens(tokens) || isOpaqueDangerousCommand(tokens, normalized) || matchesCustomDestructive(normalized) {
		return "destructive"
	}
	if isPersistenceTokens(tokens, normalized) {
		return "persistence"
	}
	return "remote_exec"
}

// isOpaqueDangerousCommand flags commands whose real effect the token classifier
// cannot see because the payload is fetched, decoded or evaluated at runtime, or
// executed through an interpreter primitive. These are escalated to destructive
// (fail-closed) so an autonomous agent cannot slip a destructive action past the
// static classifier by encoding or indirection.
func isOpaqueDangerousCommand(tokens []string, normalized string) bool {
	for _, tok := range tokens {
		if commandTokenBase(tok) == "eval" {
			return true
		}
	}
	// SQL data destruction.
	if strings.Contains(normalized, "drop table") ||
		strings.Contains(normalized, "drop database") ||
		strings.Contains(normalized, "truncate table") {
		return true
	}
	// Interpreter shell-exec primitives: arbitrary command execution with a
	// runtime-constructed, statically-opaque argument.
	for _, p := range []string{"os.system", "subprocess", "pty.spawn", "popen(", "runtime.getruntime"} {
		if strings.Contains(normalized, p) {
			return true
		}
	}
	// A fetched or decoded payload piped into a bare shell interpreter
	// (curl|sh, base64 -d|bash): the content is unknowable at classify time.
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
	raw := strings.Fields(normalizeCommandText(s))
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

func isDestructiveTokens(tokens []string) bool {
	for i, tok := range tokens {
		base := commandTokenBase(tok)
		// Disk/filesystem destroyers (mkfs, mkfs.ext4, mkfs.xfs, ...).
		if strings.HasPrefix(base, "mkfs") {
			return true
		}
		switch base {
		case "format", "format.com", "shutdown", "reboot", "reboot-computer",
			"restart-computer", "stop-computer", "bcdedit",
			"clear-disk", "initialize-disk",
			// Disk/filesystem/data destroyers.
			"dd", "shred", "wipefs", "sgdisk", "sfdisk", "fdisk", "parted",
			"truncate", "mkfs":
			return true
		case "rm":
			seenR, seenF := false, false
			for j := i + 1; j < len(tokens); j++ {
				flag := tokens[j]
				if !strings.HasPrefix(flag, "-") {
					continue
				}
				if strings.HasPrefix(flag, "--") {
					name := strings.TrimPrefix(flag, "--")
					if strings.HasPrefix(name, "recursive") {
						seenR = true
					}
					if strings.HasPrefix(name, "force") {
						seenF = true
					}
					continue
				}
				flags := strings.TrimPrefix(flag, "-")
				if strings.Contains(flags, "r") {
					seenR = true
				}
				if strings.Contains(flags, "f") {
					seenF = true
				}
			}
			if seenR && seenF {
				return true
			}
		case "remove-item":
			for j := i + 1; j < len(tokens); j++ {
				t := strings.TrimPrefix(tokens[j], "-")
				t = strings.TrimPrefix(t, "--")
				if strings.HasPrefix(t, "recurse") || t == "r" || t == "rf" {
					return true
				}
			}
		case "del", "erase":
			for j := i + 1; j < len(tokens); j++ {
				if strings.HasPrefix(tokens[j], "/") {
					return true
				}
			}
		case "reg":
			if i+1 < len(tokens) && commandTokenBase(tokens[i+1]) == "delete" {
				return true
			}
		case "vssadmin":
			for j := i + 1; j < len(tokens) && j <= i+2; j++ {
				if commandTokenBase(tokens[j]) == "delete" {
					return true
				}
			}
		case "cipher":
			for j := i + 1; j < len(tokens); j++ {
				if strings.HasPrefix(tokens[j], "/w") {
					return true
				}
			}
		}
	}
	return false
}

func isPersistenceTokens(tokens []string, normalized string) bool {
	if strings.Contains(normalized, "authorized_keys") {
		return true
	}
	for i, tok := range tokens {
		base := commandTokenBase(tok)
		switch {
		case base == "schtasks":
			for j := i + 1; j < len(tokens); j++ {
				t := commandTokenBase(tokens[j])
				if t == "/create" || t == "-create" {
					return true
				}
			}
		case base == "sc":
			if i+1 < len(tokens) && commandTokenBase(tokens[i+1]) == "create" {
				return true
			}
		case base == "reg":
			if i+1 < len(tokens) && commandTokenBase(tokens[i+1]) == "add" {
				for j := i + 2; j < len(tokens); j++ {
					t := tokens[j]
					if strings.Contains(t, "\\run") || strings.HasSuffix(t, "\\run") {
						return true
					}
				}
			}
		case base == "crontab":
			return true
		case base == "new-scheduledtask" || strings.HasPrefix(base, "new-scheduledtask"):
			return true
		case base == "new-localuser" || base == "add-localgroupmember":
			return true
		}
	}
	return false
}
