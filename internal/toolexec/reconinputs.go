package toolexec

import (
	"fmt"
	"strings"
	"unicode"

	"pwnix/internal/toolcatalog"
)

// reconStagedInputs builds the read-only staged input files for M8 recon
// tools. dnsx/httpx/katana consume /work/input/targets.txt (one validated
// target per line). No writable Files are ever staged for these paths.
func reconStagedInputs(manifest toolcatalog.Manifest, argsObj map[string]any) (map[string][]byte, error) {
	var (
		targets []string
		field   string
		maxN    int
	)
	switch manifest.Name {
	case "dnsx":
		field, maxN = "domains", 50
	case "httpx":
		field, maxN = "targets", 50
	case "katana":
		field, maxN = "urls", 10
	case "nuclei":
		field, maxN = "targets", 25
	default:
		return nil, nil
	}
	raw, ok := argsObj[field]
	if !ok {
		return nil, fmt.Errorf("toolexec: %s requires %s targets", manifest.Name, field)
	}
	switch typed := raw.(type) {
	case []any:
		targets = make([]string, 0, len(typed))
		for i, item := range typed {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("toolexec: %s %s[%d] must be a string", manifest.Name, field, i)
			}
			targets = append(targets, s)
		}
	case []string:
		targets = append(targets, typed...)
	default:
		return nil, fmt.Errorf("toolexec: %s %s must be an array of strings", manifest.Name, field)
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("toolexec: %s requires at least one target", manifest.Name)
	}
	if len(targets) > maxN {
		return nil, fmt.Errorf("toolexec: %s exceeds %d targets", manifest.Name, maxN)
	}
	var b strings.Builder
	seen := make(map[string]bool, len(targets))
	for i, target := range targets {
		if target == "" || target != strings.TrimSpace(target) {
			return nil, fmt.Errorf("toolexec: %s %s[%d] is empty or has surrounding whitespace", manifest.Name, field, i)
		}
		if len(target) > 2048 {
			return nil, fmt.Errorf("toolexec: %s %s[%d] exceeds 2048 characters", manifest.Name, field, i)
		}
		if strings.HasPrefix(target, "-") {
			return nil, fmt.Errorf("toolexec: %s %s[%d] must not start with a dash", manifest.Name, field, i)
		}
		for _, r := range target {
			if r == 0 || r == '\r' || r == '\n' || unicode.IsControl(r) {
				return nil, fmt.Errorf("toolexec: %s %s[%d] contains control characters", manifest.Name, field, i)
			}
		}
		if seen[target] {
			continue
		}
		seen[target] = true
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(target)
	}
	if b.Len() == 0 {
		return nil, fmt.Errorf("toolexec: %s requires at least one unique target", manifest.Name)
	}
	b.WriteByte('\n')
	return map[string][]byte{toolcatalog.ReconStagedTargetsPath: []byte(b.String())}, nil
}
