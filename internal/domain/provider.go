package domain

import "time"

type Protocol string

const (
	ProtocolAnthropicMessages Protocol = "anthropic_messages"
	ProtocolOpenAIResponses   Protocol = "openai_responses"
	ProtocolOpenAIChat        Protocol = "openai_chat"
)

func (p Protocol) Valid() bool {
	switch p {
	case ProtocolAnthropicMessages, ProtocolOpenAIResponses, ProtocolOpenAIChat:
		return true
	}
	return false
}

type AuthStyle string

const (
	AuthXAPIKey AuthStyle = "x_api_key"
	AuthBearer  AuthStyle = "bearer"
	AuthCustom  AuthStyle = "custom"
)

func (a AuthStyle) Valid() bool {
	switch a {
	case AuthXAPIKey, AuthBearer, AuthCustom:
		return true
	}
	return false
}

type ProviderProfile struct {
	ID                    string
	Name                  string
	Protocol              Protocol
	BaseURL               string
	APIKeyEncrypted       []byte
	AuthStyle             AuthStyle
	AuthHeaderName        string
	ExtraHeadersEncrypted []byte
	DefaultModel          string
	Models                []string
	PriceTableJSON        string
	Status                string
	CreatedAt             time.Time
	UpdatedAt             time.Time
}

type UsageRecord struct {
	ID                int64
	RunID             string
	NodeID            string
	AgentRole         string
	ProviderProfileID string
	Protocol          Protocol
	Model             string
	InputTokens       int
	OutputTokens      int
	CacheReadTokens   int
	CacheWriteTokens  int
	ReasoningTokens   int
	TotalTokens       int
	Estimated         bool
	LatencyMS         int
	ProviderRequestID string
	CreatedAt         time.Time
}

type UsageAggregate struct {
	Model             string `json:"model"`
	ProviderProfileID string `json:"provider_profile_id"`
	AgentRole         string `json:"agent_role"`
	InputTokens       int    `json:"input_tokens"`
	OutputTokens      int    `json:"output_tokens"`
	TotalTokens       int    `json:"total_tokens"`
	Requests          int    `json:"requests"`
}
