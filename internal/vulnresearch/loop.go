package vulnresearch

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"pwnix/internal/domain"
)

// FuzzCrash is one untrusted crash observation returned by the sandbox.
type FuzzCrash struct {
	Input      []byte `json:"input,omitempty"`
	Stack      string `json:"stack"`
	FaultType  string `json:"fault_type"`
	Reproduces bool   `json:"reproduces"`
}

// FuzzRunRequest is the bounded request passed to the isolated sandbox.
type FuzzRunRequest struct {
	RunID        string            `json:"run_id"`
	EngagementID string            `json:"engagement_id"`
	TargetID     string            `json:"target_id"`
	Entrypoint   string            `json:"entrypoint"`
	Engine       domain.FuzzEngine `json:"engine"`
	Language     string            `json:"language"`
	Harness      HarnessArtifact   `json:"harness"`
	Round        int               `json:"round"`
	Budget       Budget            `json:"budget"`
}

// FuzzRunResult is the sandbox result for one bounded fuzz round.
type FuzzRunResult struct {
	Executions int64       `json:"executions"`
	TimedOut   bool        `json:"timed_out"`
	Crashes    []FuzzCrash `json:"crashes"`
}

type MinimizeRequest struct {
	RunID      string    `json:"run_id"`
	Crash      FuzzCrash `json:"crash"`
	FaultClass string    `json:"fault_class"`
	MaxBytes   int64     `json:"max_bytes"`
}

type MinimizeResult struct {
	Input     []byte `json:"input"`
	SizeBytes int64  `json:"size_bytes"`
	SHA256    string `json:"sha256"`
	Reduced   bool   `json:"reduced"`
}

// Sandbox is the isolated U5 fuzz/minimize execution boundary. Implementations
// must execute only pinned sandbox images with network disabled (or Tor-only
// where explicitly applicable) and must never invoke host commands.
type Sandbox interface {
	RunFuzz(ctx context.Context, req FuzzRunRequest) (FuzzRunResult, error)
	Minimize(ctx context.Context, req MinimizeRequest) (MinimizeResult, error)
}

type classification struct {
	RootCause      string
	CWE            string
	Exploitability string
	Confidence     float64
}

func normalizeFault(raw string) string {
	f := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(f, "heap-buffer-overflow"):
		return "heap-buffer-overflow"
	case strings.Contains(f, "stack-buffer-overflow"):
		return "stack-buffer-overflow"
	case strings.Contains(f, "use-after-free"):
		return "use-after-free"
	case strings.Contains(f, "stack-overflow"):
		return "stack-overflow"
	case strings.Contains(f, "null-deref") || strings.Contains(f, "null pointer"):
		return "null-deref"
	case strings.Contains(f, "assert"):
		return "assertion"
	case strings.Contains(f, "timeout"):
		return "timeout"
	case strings.Contains(f, "oom") || strings.Contains(f, "out-of-memory"):
		return "oom"
	case strings.Contains(f, "crash") || strings.Contains(f, "segv"):
		return "crash"
	default:
		return ""
	}
}

func classifyCrash(faultType, stack string, redactor func(string) string) classification {
	fault := normalizeFault(faultType)
	if fault == "" {
		fault = normalizeFault(stack)
	}
	if fault == "" {
		fault = "crash"
	}
	switch fault {
	case "heap-buffer-overflow":
		return classification{RootCause: "heap buffer overflow in " + crashFunctionHint(stack), CWE: "CWE-787", Exploitability: "high", Confidence: 0.9}
	case "stack-buffer-overflow":
		return classification{RootCause: "stack buffer overflow in " + crashFunctionHint(stack), CWE: "CWE-121", Exploitability: "high", Confidence: 0.9}
	case "use-after-free":
		return classification{RootCause: "use-after-free in " + crashFunctionHint(stack), CWE: "CWE-416", Exploitability: "high", Confidence: 0.85}
	case "stack-overflow":
		return classification{RootCause: "stack exhaustion in " + crashFunctionHint(stack), CWE: "CWE-674", Exploitability: "medium", Confidence: 0.7}
	case "null-deref":
		return classification{RootCause: "null pointer dereference in " + crashFunctionHint(stack), CWE: "CWE-476", Exploitability: "low", Confidence: 0.6}
	case "assertion":
		return classification{RootCause: "assertion failure in " + crashFunctionHint(stack), CWE: "CWE-617", Exploitability: "low", Confidence: 0.55}
	case "timeout":
		return classification{RootCause: "resource exhaustion timeout in " + crashFunctionHint(stack), CWE: "CWE-400", Exploitability: "medium", Confidence: 0.55}
	case "oom":
		return classification{RootCause: "out-of-memory condition in " + crashFunctionHint(stack), CWE: "CWE-400", Exploitability: "low", Confidence: 0.5}
	default:
		return classification{RootCause: "unclassified crash in " + crashFunctionHint(stack), CWE: "CWE-248", Exploitability: "low", Confidence: 0.4}
	}
}

func crashFunctionHint(stack string) string {
	for _, line := range strings.Split(stack, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// Keep a short safe function hint only (no addresses/registers).
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		hint := fields[0]
		if len(hint) > 64 {
			hint = hint[:64]
		}
		return hint
	}
	return "target"
}

func canonicalStackForHash(stack string, redact func(string) string) string {
	if redact != nil {
		stack = redact(stack)
	}
	var lines []string
	for _, line := range strings.Split(stack, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// Strip volatile hex addresses and frame numbers for dedup.
		for _, token := range strings.Fields(line) {
			if strings.HasPrefix(token, "0x") {
				line = strings.ReplaceAll(line, token, "0xADDR")
			}
		}
		lines = append(lines, line)
	}
	if len(lines) > 16 {
		lines = lines[:16]
	}
	return strings.Join(lines, "\n")
}

func crashDedupKey(stack, faultType string, redact func(string) string) (string, string) {
	stackHash := sha256Hex([]byte(canonicalStackForHash(stack, redact)))
	fault := normalizeFault(faultType)
	if fault == "" {
		fault = "crash"
	}
	key := sha256Hex([]byte(fault + "\x00" + stackHash))
	return key, stackHash
}

func crashIDFromKey(key string) string {
	if len(key) > 12 {
		key = key[:12]
	}
	return "crash_" + key
}

func candidateIDFromCrash(crashID string) string {
	clean := strings.TrimPrefix(crashID, "crash_")
	if len(clean) > 12 {
		clean = clean[:12]
	}
	return "cand_" + clean
}

// classifyAndHypothesize builds deterministic root-cause classifications and
// variant/differential/patch-diff hypotheses from grounded sinks and crashes.
func (s *Service) classifyAndHypothesize(state *State) {
	red := s.redact
	for i := range state.Crashes {
		c := &state.Crashes[i]
		if c.RootCause == "" {
			cl := classifyCrash(c.FaultClass, "", red)
			c.RootCause = cl.RootCause
			c.CWE = cl.CWE
			c.Exploitability = cl.Exploitability
			c.Confidence = cl.Confidence
		}
	}
	seen := map[string]bool{}
	var hs []Hypothesis
	for _, sink := range state.Sinks {
		title := fmt.Sprintf("%s sink %s at %s:%d", sink.Kind, sink.Pattern, sink.File, sink.Line)
		base := sanitizeText(red, title, 200)
		if seen["variant:"+base] {
			continue
		}
		seen["variant:"+base] = true
		hs = append(hs, Hypothesis{
			ID: "hyp_" + sha256Hex([]byte("variant:" + base))[:12], Kind: "variant",
			Title:      "variant hypothesis: " + base,
			Detail:     "Source sink suggests an unpatched variant candidate; compare with patch diff and reproduce under bounded fuzzing.",
			Confidence: 0.5, SourceFile: sink.File, SourceLine: sink.Line,
		})
		if len(hs) >= 64 {
			break
		}
	}
	for _, c := range state.Crashes {
		title := fmt.Sprintf("%s (%s) in %s", c.FaultClass, c.CWE, c.RootCause)
		base := sanitizeText(red, title, 240)
		if !seen["differential:"+base] {
			seen["differential:"+base] = true
			hs = append(hs, Hypothesis{
				ID: "hyp_" + sha256Hex([]byte("differential:" + base))[:12], Kind: "differential",
				Title:      "differential hypothesis: " + base,
				Detail:     "Compare patched and vulnerable variants with bounded differential checks; verify mitigation impact before exploit synthesis.",
				Confidence: c.Confidence,
			})
		}
		if !seen["patch_diff:"+base] {
			seen["patch_diff:"+base] = true
			hs = append(hs, Hypothesis{
				ID: "hyp_" + sha256Hex([]byte("patch_diff:" + base))[:12], Kind: "patch_diff",
				Title:      "patch-diff hypothesis: " + base,
				Detail:     "Inspect the security patch/diff for the affected sink and hand the classified crash to the exploit synthesis stage.",
				Confidence: c.Confidence,
			})
		}
		if len(hs) >= 128 {
			break
		}
	}
	sort.SliceStable(hs, func(i, j int) bool { return hs[i].ID < hs[j].ID })
	if len(hs) > 128 {
		hs = hs[:128]
	}
	state.Hypotheses = hs
}
