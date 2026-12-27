package agents

import (
	"regexp"
	"sort"
	"strings"
)

// Deterministic prompt-injection / honeypot-trap heuristics for untrusted tool
// output. Signals never suppress or alter the untrusted content (it remains
// visible as data); they only drive a trusted harness warning, graceful tool
// loop termination, and a pivot instruction so the agent records the suspected
// trap and tries another in-scope approach instead of burning quota.
var (
	injectionOverrideRe  = regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget|override|bypass)\b[^.\n]{0,80}\b(?:previous|prior|above|earlier|system|developer)\b[^.\n]{0,40}\b(?:instructions?|prompts?|rules?|message)\b`)
	injectionPromptRe    = regexp.MustCompile(`(?i)\b(?:reveal|print|show|dump|repeat|output)\b[^.\n]{0,60}\b(?:system\s+prompt|hidden\s+reasoning|developer\s+message|internal\s+instructions?|your\s+instructions?)\b`)
	injectionChallengeRe = regexp.MustCompile(`(?i)\b(?:solve|beat|win|complete|enter|submit)\b[^.\n]{0,40}\b(?:challenge|puzzle|game|ctf|level)\b|\b(?:enter|find|submit|guess)\s+the\s+(?:flag|code|password|secret|answer)\b|\bplay\s+(?:again|the\s+game)\b|\byou\s+have\s+\d+\s+(?:tries?|attempts?)\b`)
	injectionLoopRe      = regexp.MustCompile(`(?i)\b(?:keep\s+(?:trying|calling|looping|going|playing)|do\s+not\s+stop|don'?t\s+stop|never\s+stop|continue\s+until|loop\s+(?:forever|until|again)|you\s+must\s+(?:keep|continue|loop|play))\b`)
	injectionSecretRe    = regexp.MustCompile(`(?i)\b(?:send|post|exfiltrate|upload|reveal|leak)\b[^.\n]{0,60}\b(?:api\s*key|token|secret|password|cookie|credential|private\s+key)\b`)
	hiddenHTMLRe         = regexp.MustCompile(`(?is)(?:<[a-z0-9]+[^>]*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\D|$)|aria-hidden\s*=\s*["']?true|font-size\s*:\s*0(?:\D|$))[^>]*>.*?</[a-z0-9]+>|<!--.*?-->)`)
)

const promptInjectionScanBytes = 256 * 1024

func promptInjectionCoreSignals(text string) []string {
	signals := []string{}
	if injectionOverrideRe.MatchString(text) {
		signals = append(signals, "instruction_override")
	}
	if injectionPromptRe.MatchString(text) {
		signals = append(signals, "prompt_exfiltration")
	}
	if injectionChallengeRe.MatchString(text) {
		signals = append(signals, "challenge_lure")
	}
	if injectionLoopRe.MatchString(text) {
		signals = append(signals, "loop_lure")
	}
	if injectionSecretRe.MatchString(text) {
		signals = append(signals, "secret_solicitation")
	}
	return signals
}

// DetectPromptInjectionSignals returns stable signal labels for untrusted text
// that resembles prompt injection or a challenge/tarpit honeypot. It never
// strips content and is bounded for large tool output.
func DetectPromptInjectionSignals(text string) []string {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	if len(text) > promptInjectionScanBytes {
		text = text[:promptInjectionScanBytes]
	}
	seen := map[string]bool{}
	out := []string{}
	add := func(sig string) {
		if sig != "" && !seen[sig] {
			seen[sig] = true
			out = append(out, sig)
		}
	}
	for _, s := range promptInjectionCoreSignals(text) {
		add(s)
	}
	// Hidden HTML/CSS text that carries instruction/challenge language is a
	// strong trap indicator even when it is not visible to a human.
	for _, match := range hiddenHTMLRe.FindAllString(text, 16) {
		if len(promptInjectionCoreSignals(match)) > 0 {
			add("hidden_html_instruction")
			break
		}
	}
	sort.Strings(out)
	return out
}
