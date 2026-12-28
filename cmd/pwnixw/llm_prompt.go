package main

import (
	"context"

	"pwnix/internal/config"
	"pwnix/internal/store"
)

// llmSystemPromptSuffixResolver returns the effective global LLM system-prompt
// suffix for each provider call. An operator override saved from the settings
// UI takes effect immediately; when no override exists (or the stored value is
// unreadable) the startup/config default is used.
func llmSystemPromptSuffixResolver(st *store.Store, fallback string) func(context.Context) string {
	return func(ctx context.Context) string {
		if st == nil {
			return fallback
		}
		if ctx == nil {
			ctx = context.Background()
		}
		raw, err := st.GetSetting(ctx, config.LLMSystemPromptSuffixSettingKey)
		if err == nil {
			clean, nerr := config.NormalizeLLMSystemPromptSuffix(raw)
			if nerr == nil {
				return clean
			}
		}
		return fallback
	}
}
