package providers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"

	"pwnix/internal/domain"
)

type openaiChatAdapter struct{}

func NewOpenAIChatAdapter() Adapter { return &openaiChatAdapter{} }

func (a *openaiChatAdapter) Protocol() domain.Protocol { return domain.ProtocolOpenAIChat }

type chatRequest struct {
	Model              string             `json:"model"`
	Messages           []chatMessage      `json:"messages"`
	Tools              []chatTool         `json:"tools,omitempty"`
	MaxTokens          int                `json:"max_tokens,omitempty"`
	Temperature        *float64           `json:"temperature,omitempty"`
	Stream             bool               `json:"stream"`
	StreamOptions      *chatStreamOptions `json:"stream_options,omitempty"`
	ChatTemplateKwargs map[string]any     `json:"chat_template_kwargs,omitempty"`
	ReasoningEffort    string             `json:"reasoning_effort,omitempty"`
}

type chatStreamOptions struct {
	IncludeUsage bool `json:"include_usage"`
}

type chatMessage struct {
	Role       string         `json:"role"`
	Content    any            `json:"content,omitempty"`
	ToolCalls  []chatToolCall `json:"tool_calls,omitempty"`
	ToolCallID string         `json:"tool_call_id,omitempty"`
}

type chatToolCall struct {
	ID       string       `json:"id"`
	Type     string       `json:"type"`
	Function chatFunction `json:"function"`
}

type chatFunction struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

type chatTool struct {
	Type     string          `json:"type"`
	Function chatToolFuncDef `json:"function"`
}

type chatToolFuncDef struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters,omitempty"`
}

// parseChatModelVariant strips an optional OpenCode-style reasoning variant
// suffix (#off, #high, #max) from the model reference and maps it to the
// provider's chat_template_kwargs/reasoning_effort request fields. Text calls
// default to thinking enabled with reasoning_effort=high; #off explicitly
// disables thinking. Unknown suffixes leave the model string untouched and use
// the high default.
func parseChatModelVariant(model string) (string, map[string]any, string) {
	idx := strings.LastIndex(model, "#")
	if idx <= 0 {
		return model, map[string]any{"thinking": true}, "high"
	}
	switch strings.ToLower(strings.TrimSpace(model[idx+1:])) {
	case "off":
		return strings.TrimSpace(model[:idx]), map[string]any{"thinking": false}, ""
	case "high":
		return strings.TrimSpace(model[:idx]), map[string]any{"thinking": true}, "high"
	case "max":
		return strings.TrimSpace(model[:idx]), map[string]any{"thinking": true}, "max"
	default:
		return model, map[string]any{"thinking": true}, "high"
	}
}

func buildChatRequest(req Request) chatRequest {
	model, chatTemplateKwargs, reasoningEffort := parseChatModelVariant(req.Model)
	out := chatRequest{
		Model:              model,
		Stream:             true,
		StreamOptions:      &chatStreamOptions{IncludeUsage: true},
		Temperature:        req.Temperature,
		ChatTemplateKwargs: chatTemplateKwargs,
		ReasoningEffort:    reasoningEffort,
	}
	if req.MaxTokens > 0 {
		out.MaxTokens = req.MaxTokens
	}
	if req.System != "" {
		out.Messages = append(out.Messages, chatMessage{Role: "system", Content: req.System})
	}
	for _, m := range req.Messages {
		switch m.Role {
		case RoleTool:
			for _, part := range m.Content {
				if part.Type == "tool_result" {
					out.Messages = append(out.Messages, chatMessage{Role: "tool", ToolCallID: part.ToolCallID, Content: part.Output})
				}
			}
		case RoleAssistant:
			cm := chatMessage{Role: "assistant"}
			var texts []string
			for _, part := range m.Content {
				switch part.Type {
				case "text":
					texts = append(texts, part.Text)
				case "tool_call":
					cm.ToolCalls = append(cm.ToolCalls, chatToolCall{ID: part.ToolCallID, Type: "function", Function: chatFunction{Name: part.ToolName, Arguments: part.Arguments}})
				}
			}
			cm.Content = strings.Join(texts, "\n")
			out.Messages = append(out.Messages, cm)
		default:
			out.Messages = append(out.Messages, chatMessage{Role: string(m.Role), Content: openAIContent(m, false)})
		}
	}
	for _, t := range req.Tools {
		out.Tools = append(out.Tools, chatTool{Type: "function", Function: chatToolFuncDef{Name: t.Name, Description: t.Description, Parameters: t.InputSchema}})
	}
	return out
}

func (a *openaiChatAdapter) Stream(ctx context.Context, profile domain.ProviderProfile, creds Credentials, req Request) (<-chan StreamEvent, error) {
	payload, err := json.Marshal(buildChatRequest(req))
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, joinEndpoint(profile.BaseURL, "chat/completions"), bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	applyAuth(httpReq.Header, profile, creds.APIKey)
	applyExtraHeaders(httpReq.Header, creds)
	resp, err := doRequest(httpReq)
	if err != nil {
		return nil, err
	}
	ch := make(chan StreamEvent, 16)
	go func() {
		defer close(ch)
		defer resp.Body.Close()
		parseChatStream(resp.Body, ch, ctx)
	}()
	return ch, nil
}

type chatWireChunk struct {
	Choices []struct {
		Delta struct {
			Content          string `json:"content"`
			ReasoningContent string `json:"reasoning_content"`
			Reasoning        string `json:"reasoning"`
			ToolCalls        []struct {
				Index    int    `json:"index"`
				ID       string `json:"id"`
				Function struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"delta"`
		FinishReason *string `json:"finish_reason"`
	} `json:"choices"`
	Usage *struct {
		PromptTokens        int `json:"prompt_tokens"`
		CompletionTokens    int `json:"completion_tokens"`
		PromptTokensDetails struct {
			CachedTokens int `json:"cached_tokens"`
		} `json:"prompt_tokens_details"`
		CompletionTokensDetails struct {
			ReasoningTokens int `json:"reasoning_tokens"`
		} `json:"completion_tokens_details"`
	} `json:"usage"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

func parseChatStream(r io.Reader, out chan<- StreamEvent, ctx context.Context) {
	type toolState struct {
		id   string
		name strings.Builder
		args strings.Builder
	}
	tools := map[int]*toolState{}
	usage := Usage{}
	hasUsage := false
	finished := false
	stopReason := ""
	send := func(ev StreamEvent) {
		select {
		case out <- ev:
		case <-ctx.Done():
		}
	}
	flushTools := func() {
		keys := make([]int, 0, len(tools))
		for k := range tools {
			keys = append(keys, k)
		}
		sort.Ints(keys)
		for _, k := range keys {
			st := tools[k]
			id := st.id
			if id == "" {
				id = fmt.Sprintf("call_%d", k)
			}
			args := st.args.String()
			if args == "" {
				args = "{}"
			}
			send(StreamEvent{Type: EventToolCall, ToolCall: &ToolCall{ID: id, Name: st.name.String(), Arguments: args}})
			delete(tools, k)
		}
	}
	finish := func() {
		if finished {
			return
		}
		finished = true
		flushTools()
		if hasUsage {
			total := WithTotal(domain.ProtocolOpenAIChat, usage)
			send(StreamEvent{Type: EventUsage, Usage: &total})
		}
		send(StreamEvent{Type: EventDone, StopReason: stopReason})
	}
	err := ReadSSE(r, func(ev SSEEvent) error {
		data := strings.TrimSpace(ev.Data)
		if data == "" {
			return nil
		}
		if data == "[DONE]" {
			finish()
			return nil
		}
		var c chatWireChunk
		if err := json.Unmarshal([]byte(data), &c); err != nil {
			return err
		}
		if c.Error != nil && c.Error.Message != "" {
			send(StreamEvent{Type: EventError, Error: c.Error.Message})
			return nil
		}
		if c.Usage != nil {
			hasUsage = true
			usage = Usage{
				InputTokens:     c.Usage.PromptTokens,
				OutputTokens:    c.Usage.CompletionTokens,
				CacheReadTokens: c.Usage.PromptTokensDetails.CachedTokens,
				ReasoningTokens: c.Usage.CompletionTokensDetails.ReasoningTokens,
			}
		}
		for _, choice := range c.Choices {
			if choice.Delta.ReasoningContent != "" {
				send(StreamEvent{Type: EventReasoningDelta, Text: choice.Delta.ReasoningContent})
			}
			if choice.Delta.Reasoning != "" {
				send(StreamEvent{Type: EventReasoningDelta, Text: choice.Delta.Reasoning})
			}
			if choice.Delta.Content != "" {
				send(StreamEvent{Type: EventTextDelta, Text: choice.Delta.Content})
			}
			for _, tc := range choice.Delta.ToolCalls {
				st := tools[tc.Index]
				if st == nil {
					st = &toolState{}
					tools[tc.Index] = st
				}
				if tc.ID != "" {
					st.id = tc.ID
				}
				st.name.WriteString(tc.Function.Name)
				st.args.WriteString(tc.Function.Arguments)
			}
			if choice.FinishReason != nil && *choice.FinishReason != "" {
				stopReason = *choice.FinishReason
				flushTools()
			}
		}
		return nil
	})
	if err != nil {
		send(StreamEvent{Type: EventError, Error: err.Error()})
	}
	finish()
}
