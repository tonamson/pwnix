package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLoadLLMSystemPromptSuffixInline(t *testing.T) {
	t.Setenv("PWNIX_DATA_DIR", t.TempDir())
	t.Setenv("PWNIX_LLM_SYSTEM_PROMPT_SUFFIX_FILE", "")
	t.Setenv("PWNIX_LLM_SYSTEM_PROMPT_SUFFIX", "  global suffix  ")
	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, "global suffix", cfg.LLMSystemPromptSuffix)
}

func TestLoadLLMSystemPromptSuffixFileAndInline(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PWNIX_DATA_DIR", dir)
	path := filepath.Join(dir, "suffix.md")
	require.NoError(t, os.WriteFile(path, []byte("from file\n\nsecond line\n"), 0o600))
	t.Setenv("PWNIX_LLM_SYSTEM_PROMPT_SUFFIX_FILE", path)
	t.Setenv("PWNIX_LLM_SYSTEM_PROMPT_SUFFIX", "from inline")
	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, "from file\n\nsecond line\n\nfrom inline", cfg.LLMSystemPromptSuffix)
}

func TestLoadLLMSystemPromptSuffixRejectsInvalidFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PWNIX_DATA_DIR", dir)
	t.Setenv("PWNIX_LLM_SYSTEM_PROMPT_SUFFIX", "")

	t.Setenv("PWNIX_LLM_SYSTEM_PROMPT_SUFFIX_FILE", filepath.Join(dir, "missing.md"))
	_, err := Load()
	require.ErrorContains(t, err, "PWNIX_LLM_SYSTEM_PROMPT_SUFFIX_FILE")

	nulPath := filepath.Join(dir, "nul.md")
	require.NoError(t, os.WriteFile(nulPath, []byte("abc\x00def"), 0o600))
	t.Setenv("PWNIX_LLM_SYSTEM_PROMPT_SUFFIX_FILE", nulPath)
	_, err = Load()
	require.ErrorContains(t, err, "NUL")

	largePath := filepath.Join(dir, "large.md")
	require.NoError(t, os.WriteFile(largePath, []byte(strings.Repeat("x", MaxLLMSystemPromptSuffixBytes+1)), 0o600))
	t.Setenv("PWNIX_LLM_SYSTEM_PROMPT_SUFFIX_FILE", largePath)
	_, err = Load()
	require.ErrorContains(t, err, "exceeds")
}

func TestLoadLLMSystemPromptSuffixEmptyByDefault(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PWNIX_DATA_DIR", dir)
	t.Setenv("PWNIX_LLM_SYSTEM_PROMPT_SUFFIX_FILE", "")
	t.Setenv("PWNIX_LLM_SYSTEM_PROMPT_SUFFIX", "")
	cfg, err := Load()
	require.NoError(t, err)
	require.Empty(t, cfg.LLMSystemPromptSuffix)
	require.NotContains(t, cfg.String(), "global suffix")
}

func TestNormalizeLLMSystemPromptSuffix(t *testing.T) {
	clean, err := NormalizeLLMSystemPromptSuffix("  hello\nworld  ")
	require.NoError(t, err)
	require.Equal(t, "hello\nworld", clean)

	clean, err = NormalizeLLMSystemPromptSuffix("   ")
	require.NoError(t, err)
	require.Empty(t, clean)

	_, err = NormalizeLLMSystemPromptSuffix("bad\x00value")
	require.ErrorContains(t, err, "NUL")

	_, err = NormalizeLLMSystemPromptSuffix(string([]byte{0xff, 0xfe}))
	require.ErrorContains(t, err, "UTF-8")

	_, err = NormalizeLLMSystemPromptSuffix(strings.Repeat("x", MaxLLMSystemPromptSuffixBytes+1))
	require.ErrorContains(t, err, "exceeds")
}
