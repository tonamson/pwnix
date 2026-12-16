package providers

import "rtresearch/internal/domain"

func WithTotal(protocol domain.Protocol, u Usage) Usage {
	if protocol == domain.ProtocolAnthropicMessages {
		u.TotalTokens = u.InputTokens + u.OutputTokens + u.CacheReadTokens + u.CacheWriteTokens
	} else {
		u.TotalTokens = u.InputTokens + u.OutputTokens
	}
	return u
}
