package providers

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"rtresearch/internal/domain"
)

type anthropicAdapter struct{}

func NewAnthropicAdapter() Adapter { return &anthropicAdapter{} }

func (a *anthropicAdapter) Protocol() domain.Protocol { return domain.ProtocolAnthropicMessages }

type anthropicRequest struct {
	Model       string             `json:"model"`
	MaxTokens   int                `json:"max_tokens"`
	System      string             `json:"system,omitempty"`
	Messages    []anthropicMessage `json:"messages"`
	Tools       []anthropicTool    `json:"tools,omitempty"`
	Stream      bool               `json:"stream"`
	Temperature *float64           `json:"temperature,omitempty"`
}

type anthropicMessage struct {
	Role    string           `json:"role"`
	Content []anthropicBlock `json:"content"`
}

type anthropicBlock struct {
	Source    map[string]string `json:"source,omitempty"`
	Type      string            `json:"type"`
	Text      string            `json:"text,omitempty"`
	ID        string            `json:"id,omitempty"`
	Name      string            `json:"name,omitempty"`
	Input     json.RawMessage   `json:"input,omitempty"`
	ToolUseID string            `json:"tool_use_id,omitempty"`
	Content   string            `json:"content,omitempty"`
	IsError   bool              `json:"is_error,omitempty"`
}

type anthropicTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"input_schema"`
}

func buildAnthropicRequest(req Request) anthropicRequest {
	out := anthropicRequest{Model: req.Model, MaxTokens: req.MaxTokens, System: req.System, Stream: true, Temperature: req.Temperature}
	if out.MaxTokens <= 0 {
		out.MaxTokens = 1024
	}
	for _, m := range req.Messages {
		role := string(m.Role)
		if role == "tool" {
			role = "user"
		}
		am := anthropicMessage{Role: role}
		for _, part := range m.Content {
			switch part.Type {
			case "text":
				am.Content = append(am.Content, anthropicBlock{Type: "text", Text: part.Text})
			case "image":
				prefix, data, ok := strings.Cut(part.ImageURL, ",")
				if ok && m.Role == RoleUser {
					media := strings.TrimSuffix(strings.TrimPrefix(prefix, "data:"), ";base64")
					am.Content = append(am.Content, anthropicBlock{Type: "image", Source: map[string]string{
						"type": "base64", "media_type": media, "data": data,
					}})
				}
			case "tool_call":
				input := json.RawMessage(part.Arguments)
				if !json.Valid(input) {
					input = json.RawMessage(`{}`)
				}
				am.Content = append(am.Content, anthropicBlock{Type: "tool_use", ID: part.ToolCallID, Name: part.ToolName, Input: input})
			case "tool_result":
				am.Content = append(am.Content, anthropicBlock{Type: "tool_result", ToolUseID: part.ToolCallID, Content: part.Output, IsError: part.IsError})
			}
		}
		if len(am.Content) == 0 {
			am.Content = []anthropicBlock{{Type: "text", Text: ""}}
		}
		out.Messages = append(out.Messages, am)
	}
	for _, t := range req.Tools {
		out.Tools = append(out.Tools, anthropicTool{Name: t.Name, Description: t.Description, InputSchema: t.InputSchema})
	}
	return out
}

func (a *anthropicAdapter) Stream(ctx context.Context, profile domain.ProviderProfile, creds Credentials, req Request) (<-chan StreamEvent, error) {
	payload, err := json.Marshal(buildAnthropicRequest(req))
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, joinEndpoint(profile.BaseURL, "messages"), bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("anthropic-version", "2023-06-01")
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
		parseAnthropicStream(resp.Body, ch, ctx)
	}()
	return ch, nil
}

type anthropicWireUsage struct {
	InputTokens              int `json:"input_tokens"`
	OutputTokens             int `json:"output_tokens"`
	CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
	CacheReadInputTokens     int `json:"cache_read_input_tokens"`
}

type anthropicWireEvent struct {
	Type    string `json:"type"`
	Message *struct {
		Usage anthropicWireUsage `json:"usage"`
	} `json:"message"`
	Index        int `json:"index"`
	ContentBlock *struct {
		Type string `json:"type"`
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"content_block"`
	Delta *struct {
		Type        string `json:"type"`
		Text        string `json:"text"`
		Thinking    string `json:"thinking"`
		PartialJSON string `json:"partial_json"`
		StopReason  string `json:"stop_reason"`
	} `json:"delta"`
	Usage *anthropicWireUsage `json:"usage"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

func parseAnthropicStream(r io.Reader, out chan<- StreamEvent, ctx context.Context) {
	type toolState struct {
		id   string
		name string
		args []byte
	}
	tools := map[int]*toolState{}
	usage := Usage{}
	stopReason := ""
	send := func(ev StreamEvent) {
		select {
		case out <- ev:
		case <-ctx.Done():
		}
	}
	err := ReadSSE(r, func(ev SSEEvent) error {
		data := strings.TrimSpace(ev.Data)
		if data == "" {
			return nil
		}
		var e anthropicWireEvent
		if err := json.Unmarshal([]byte(data), &e); err != nil {
			return err
		}
		switch e.Type {
		case "message_start":
			if e.Message != nil {
				usage.InputTokens = e.Message.Usage.InputTokens
				usage.CacheReadTokens = e.Message.Usage.CacheReadInputTokens
				usage.CacheWriteTokens = e.Message.Usage.CacheCreationInputTokens
			}
		case "content_block_start":
			if e.ContentBlock != nil && e.ContentBlock.Type == "tool_use" {
				tools[e.Index] = &toolState{id: e.ContentBlock.ID, name: e.ContentBlock.Name}
			}
		case "content_block_delta":
			if e.Delta != nil {
				if e.Delta.Type == "text_delta" {
					send(StreamEvent{Type: EventTextDelta, Text: e.Delta.Text})
				}
				if e.Delta.Type == "thinking_delta" && e.Delta.Thinking != "" {
					send(StreamEvent{Type: EventReasoningDelta, Text: e.Delta.Thinking})
				}
				if e.Delta.Type == "input_json_delta" {
					if st := tools[e.Index]; st != nil {
						st.args = append(st.args, e.Delta.PartialJSON...)
					}
				}
			}
		case "content_block_stop":
			if st := tools[e.Index]; st != nil {
				args := string(st.args)
				if len(st.args) == 0 {
					args = "{}"
				}
				send(StreamEvent{Type: EventToolCall, ToolCall: &ToolCall{ID: st.id, Name: st.name, Arguments: args}})
				delete(tools, e.Index)
			}
		case "message_delta":
			if e.Delta != nil && e.Delta.StopReason != "" {
				stopReason = e.Delta.StopReason
			}
			if e.Usage != nil {
				usage.OutputTokens = e.Usage.OutputTokens
			}
		case "message_stop":
			total := WithTotal(domain.ProtocolAnthropicMessages, usage)
			send(StreamEvent{Type: EventUsage, Usage: &total})
			send(StreamEvent{Type: EventDone, StopReason: stopReason})
		case "error":
			msg := "anthropic stream error"
			if e.Error != nil && e.Error.Message != "" {
				msg = e.Error.Message
			}
			send(StreamEvent{Type: EventError, Error: msg})
		}
		return nil
	})
	if err != nil {
		send(StreamEvent{Type: EventError, Error: err.Error()})
	}
}
