package toolcatalog

import (
	"strings"
	"unicode"
)

// ClassifyCommand applies the shared U2 command classifier to a manifest
// command/script argument. It returns "destructive", "persistence" or
// "remote_exec" and is case-insensitive; Unicode whitespace, control
// characters and zero-width format characters are normalized so trivial
// obfuscation cannot change the classification. Destructive matches take
// precedence over persistence (fail-closed policy escalation).
func ClassifyCommand(s string) string {
	tokens := commandTokens(s)
	if len(tokens) == 0 {
		return "remote_exec"
	}
	if isDestructiveTokens(tokens) {
		return "destructive"
	}
	if isPersistenceTokens(tokens, normalizeCommandText(s)) {
		return "persistence"
	}
	return "remote_exec"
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
		switch base {
		case "format", "format.com", "shutdown", "reboot", "reboot-computer",
			"restart-computer", "stop-computer", "bcdedit",
			"clear-disk", "initialize-disk":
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
