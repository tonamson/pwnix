package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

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
