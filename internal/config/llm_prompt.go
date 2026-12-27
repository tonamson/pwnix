package config

import (
	"fmt"
	"os"
	"strings"

	"pwnix/internal/envx"
)

const maxLLMSystemPromptSuffixBytes = 1 << 20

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
		if info.Size() > maxLLMSystemPromptSuffixBytes {
			return "", fmt.Errorf("PWNIX_LLM_SYSTEM_PROMPT_SUFFIX_FILE exceeds %d bytes", maxLLMSystemPromptSuffixBytes)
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
		if len(inline) > maxLLMSystemPromptSuffixBytes {
			return "", fmt.Errorf("PWNIX_LLM_SYSTEM_PROMPT_SUFFIX exceeds %d bytes", maxLLMSystemPromptSuffixBytes)
		}
		if strings.ContainsRune(inline, '\x00') {
			return "", fmt.Errorf("PWNIX_LLM_SYSTEM_PROMPT_SUFFIX contains NUL byte")
		}
		parts = append(parts, inline)
	}
	return strings.Join(parts, "\n\n"), nil
}
