package config

import (
	"fmt"
	"os"
	"strings"
	"unicode/utf8"

	"pwnix/internal/envx"
)

// MaxLLMSystemPromptSuffixBytes bounds the global system-prompt suffix accepted
// from config and from the operator settings API.
const MaxLLMSystemPromptSuffixBytes = 1 << 20

// LLMSystemPromptSuffixSettingKey is the settings-table key holding the
// operator-edited global system-prompt suffix. When absent, the config
// file/inline suffix is used as the default.
const LLMSystemPromptSuffixSettingKey = "llm_system_prompt_suffix"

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

// loadLLMSystemPromptSuffix reads the optional global LLM system-prompt suffix
// from PWNIX_LLM_SYSTEM_PROMPT_SUFFIX_FILE and/or
// PWNIX_LLM_SYSTEM_PROMPT_SUFFIX. When both are set the file content is used
// first and the inline text is appended after it. Empty whitespace-only values
// are ignored; unreadable/oversized files or NUL bytes fail config load closed.
func loadLLMSystemPromptSuffix() (string, error) {
	parts := []string{}
	filePath := strings.TrimSpace(envx.Getenv("PWNIX_LLM_SYSTEM_PROMPT_SUFFIX_FILE"))
	if filePath != "" {
		info, err := os.Stat(filePath)
		if err != nil {
			return "", fmt.Errorf("PWNIX_LLM_SYSTEM_PROMPT_SUFFIX_FILE: %w", err)
		}
		if info.IsDir() {
			return "", fmt.Errorf("PWNIX_LLM_SYSTEM_PROMPT_SUFFIX_FILE must be a regular file")
		}
		if info.Size() > MaxLLMSystemPromptSuffixBytes {
			return "", fmt.Errorf("PWNIX_LLM_SYSTEM_PROMPT_SUFFIX_FILE exceeds %d bytes", MaxLLMSystemPromptSuffixBytes)
		}
		raw, err := os.ReadFile(filePath)
		if err != nil {
			return "", fmt.Errorf("PWNIX_LLM_SYSTEM_PROMPT_SUFFIX_FILE: %w", err)
		}
		text := strings.TrimSpace(string(raw))
		if strings.ContainsRune(text, '\x00') {
			return "", fmt.Errorf("PWNIX_LLM_SYSTEM_PROMPT_SUFFIX_FILE contains NUL byte")
		}
		if text != "" {
			parts = append(parts, text)
		}
	}
	inline := strings.TrimSpace(envx.Getenv("PWNIX_LLM_SYSTEM_PROMPT_SUFFIX"))
	if inline != "" {
		if len(inline) > MaxLLMSystemPromptSuffixBytes {
			return "", fmt.Errorf("PWNIX_LLM_SYSTEM_PROMPT_SUFFIX exceeds %d bytes", MaxLLMSystemPromptSuffixBytes)
		}
		if strings.ContainsRune(inline, '\x00') {
			return "", fmt.Errorf("PWNIX_LLM_SYSTEM_PROMPT_SUFFIX contains NUL byte")
		}
		parts = append(parts, inline)
	}
	return strings.Join(parts, "\n\n"), nil
}
