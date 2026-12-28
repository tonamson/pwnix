package main

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/config"
	"pwnix/internal/store"
)

func TestLLMSystemPromptSuffixResolverUsesDatabaseValues(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	resolver := llmSystemPromptSuffixResolver(st)
	defaultPrompt, err := st.GetSetting(ctx, config.LLMSystemPromptSuffixDefaultSettingKey)
	require.NoError(t, err)
	require.NotEmpty(t, defaultPrompt)
	require.Equal(t, defaultPrompt, resolver(ctx))

	require.NoError(t, st.PutSetting(ctx, config.LLMSystemPromptSuffixSettingKey, "  custom suffix  ", time.Now().UTC()))
	require.Equal(t, "custom suffix", resolver(ctx))

	require.NoError(t, st.PutSetting(ctx, config.LLMSystemPromptSuffixSettingKey, "", time.Now().UTC()))
	require.Empty(t, resolver(ctx), "explicit empty current value disables the suffix")

	require.NoError(t, st.PutSetting(ctx, config.LLMSystemPromptSuffixSettingKey, "bad\x00value", time.Now().UTC()))
	require.Equal(t, defaultPrompt, resolver(ctx), "invalid current value falls back to database default")

	require.Empty(t, llmSystemPromptSuffixResolver(nil)(ctx))
}
