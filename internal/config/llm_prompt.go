package config

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// MaxLLMSystemPromptSuffixBytes bounds the global system-prompt suffix accepted
// from the operator settings API.
const MaxLLMSystemPromptSuffixBytes = 1 << 20

// LLMSystemPromptSuffixSettingKey is the settings-table key holding the current
// global LLM system prompt. LLMSystemPromptSuffixDefaultSettingKey holds the
// seeded default stored in the database.
const (
	LLMSystemPromptSuffixSettingKey        = "llm_system_prompt_suffix"
	LLMSystemPromptSuffixDefaultSettingKey = "llm_system_prompt_suffix_default"
)

// NormalizeLLMSystemPromptSuffix validates and trims an operator-supplied
// global suffix. Empty text is allowed (it disables the suffix).
func NormalizeLLMSystemPromptSuffix(raw string) (string, error) {
	if len(raw) > MaxLLMSystemPromptSuffixBytes {
		return "", fmt.Errorf("global system prompt exceeds %d bytes", MaxLLMSystemPromptSuffixBytes)
	}
	if !utf8.ValidString(raw) {
		return "", fmt.Errorf("global system prompt is not valid UTF-8")
	}
	if strings.ContainsRune(raw, '\x00') {
		return "", fmt.Errorf("global system prompt contains NUL byte")
	}
	return strings.TrimSpace(raw), nil
}
