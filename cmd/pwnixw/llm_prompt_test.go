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

func TestLLMSystemPromptSuffixResolverUsesOverrideAndFallback(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	resolver := llmSystemPromptSuffixResolver(st, "config default")
	require.Equal(t, "config default", resolver(ctx))

	require.NoError(t, st.PutSetting(ctx, config.LLMSystemPromptSuffixSettingKey, "  custom suffix  ", time.Now().UTC()))
	require.Equal(t, "custom suffix", resolver(ctx))

	require.NoError(t, st.PutSetting(ctx, config.LLMSystemPromptSuffixSettingKey, "", time.Now().UTC()))
	require.Empty(t, resolver(ctx), "explicit empty override disables the suffix")

	require.NoError(t, st.PutSetting(ctx, config.LLMSystemPromptSuffixSettingKey, "bad\x00value", time.Now().UTC()))
	require.Equal(t, "config default", resolver(ctx), "invalid stored override falls back to config default")

	require.Equal(t, "fallback", llmSystemPromptSuffixResolver(nil, "fallback")(ctx))
}
