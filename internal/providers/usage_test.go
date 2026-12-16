package providers

import (
	"testing"

	"github.com/stretchr/testify/require"
	"rtresearch/internal/domain"
)

func TestWithTotalPerProtocol(t *testing.T) {
	anthropic := WithTotal(domain.ProtocolAnthropicMessages, Usage{InputTokens: 10, OutputTokens: 20, CacheReadTokens: 5, CacheWriteTokens: 2})
	require.Equal(t, 37, anthropic.TotalTokens)

	openai := WithTotal(domain.ProtocolOpenAIResponses, Usage{InputTokens: 12, OutputTokens: 8, CacheReadTokens: 4, ReasoningTokens: 3})
	require.Equal(t, 20, openai.TotalTokens)
	require.Equal(t, 4, openai.CacheReadTokens)
	require.Equal(t, 3, openai.ReasoningTokens)
}
