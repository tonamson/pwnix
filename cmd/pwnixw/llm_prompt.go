package main

import (
	"context"

	"pwnix/internal/config"
	"pwnix/internal/store"
)

// llmSystemPromptSuffixResolver returns the effective global LLM system-prompt
// suffix for each provider call from the database. The current value wins;
// when it is absent or invalid the seeded default row is used.
func llmSystemPromptSuffixResolver(st *store.Store) func(context.Context) string {
	return func(ctx context.Context) string {
		if st == nil {
			return ""
		}
		if ctx == nil {
			ctx = context.Background()
		}
		for _, key := range []string{
			config.LLMSystemPromptSuffixSettingKey,
			config.LLMSystemPromptSuffixDefaultSettingKey,
		} {
			raw, err := st.GetSetting(ctx, key)
			if err != nil {
				continue
			}
			clean, nerr := config.NormalizeLLMSystemPromptSuffix(raw)
			if nerr == nil {
				return clean
			}
		}
		return ""
	}
}
