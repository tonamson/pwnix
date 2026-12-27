package providers

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"pwnix/internal/domain"
)

type openaiResponsesAdapter struct{}

func NewOpenAIResponsesAdapter() Adapter { return &openaiResponsesAdapter{} }

func (a *openaiResponsesAdapter) Protocol() domain.Protocol { return domain.ProtocolOpenAIResponses }

type responsesRequest struct {
	Model           string              `json:"model"`
	Instructions    string              `json:"instructions,omitempty"`
	Input           []any               `json:"input"`
	Tools           []responsesTool     `json:"tools,omitempty"`
	MaxOutputTokens int                 `json:"max_output_tokens,omitempty"`
	Stream          bool                `json:"stream"`
	Temperature     *float64            `json:"temperature,omitempty"`
	Reasoning       *responsesReasoning `json:"reasoning,omitempty"`
}

type responsesReasoning struct {
	Effort string `json:"effort,omitempty"`
}

type responsesTool struct {
	Type        string          `json:"type"`
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters,omitempty"`
}

func buildResponsesRequest(req Request) responsesRequest {
	model, _, effort := parseChatModelVariant(req.Model)
	out := responsesRequest{Model: model, Instructions: req.System, Stream: true, Temperature: req.Temperature}
	// Text generation defaults to high reasoning effort for OpenAI responses;
	// #off disables the reasoning block, #high/#max map to their effort level.
	if effort != "" {
		out.Reasoning = &responsesReasoning{Effort: effort}
	}
	if req.MaxTokens > 0 {
		out.MaxOutputTokens = req.MaxTokens
	}
	for _, m := range req.Messages {
		switch m.Role {
		case RoleTool:
			for _, part := range m.Content {
				if part.Type == "tool_result" {
					out.Input = append(out.Input, map[string]any{"type": "function_call_output", "call_id": part.ToolCallID, "output": part.Output})
				}
			}
		case RoleAssistant:
			var texts []string
			for _, part := range m.Content {
				switch part.Type {
				case "text":
					texts = append(texts, part.Text)
				case "tool_call":
					out.Input = append(out.Input, map[string]any{"type": "function_call", "call_id": part.ToolCallID, "name": part.ToolName, "arguments": part.Arguments})
				}
			}
			if len(texts) > 0 {
				out.Input = append(out.Input, map[string]any{"role": "assistant", "content": strings.Join(texts, "\n")})
			}
		default:
			if content := openAIContent(m, true); content != nil {
				out.Input = append(out.Input, map[string]any{"role": string(m.Role), "content": content})
			}
		}
	}
	for _, t := range req.Tools {
		out.Tools = append(out.Tools, responsesTool{Type: "function", Name: t.Name, Description: t.Description, Parameters: t.InputSchema})
	}
	return out
}

func (a *openaiResponsesAdapter) Stream(ctx context.Context, profile domain.ProviderProfile, creds Credentials, req Request) (<-chan StreamEvent, error) {
	payload, err := json.Marshal(buildResponsesRequest(req))
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, joinEndpoint(profile.BaseURL, "responses"), bytes.NewReader(payload))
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
		parseResponsesStream(resp.Body, ch, ctx)
	}()
	return ch, nil
}

type responsesWireEvent struct {
	Type      string `json:"type"`
	Delta     string `json:"delta"`
	ItemID    string `json:"item_id"`
	Arguments string `json:"arguments"`
	Item      *struct {
		ID        string `json:"id"`
		Type      string `json:"type"`
		CallID    string `json:"call_id"`
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"item"`
	Response *struct {
		Usage struct {
			InputTokens        int `json:"input_tokens"`
			OutputTokens       int `json:"output_tokens"`
			InputTokensDetails struct {
				CachedTokens int `json:"cached_tokens"`
			} `json:"input_tokens_details"`
			OutputTokensDetails struct {
				ReasoningTokens int `json:"reasoning_tokens"`
			} `json:"output_tokens_details"`
		} `json:"usage"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	} `json:"response"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
	Message string `json:"message"`
}

func parseResponsesStream(r io.Reader, out chan<- StreamEvent, ctx context.Context) {
	type toolState struct {
		id   string
		name string
		args strings.Builder
	}
	tools := map[string]*toolState{}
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
		var e responsesWireEvent
		if err := json.Unmarshal([]byte(data), &e); err != nil {
			return err
		}
		switch e.Type {
		case "response.output_item.added":
			if e.Item != nil && e.Item.Type == "function_call" {
				key := e.Item.ID
				if key == "" {
					key = e.Item.CallID
				}
				tools[key] = &toolState{id: e.Item.CallID, name: e.Item.Name}
			}
		case "response.function_call_arguments.delta":
			if st := tools[e.ItemID]; st != nil {
				st.args.WriteString(e.Delta)
			}
		case "response.output_item.done":
			if e.Item != nil && e.Item.Type == "function_call" {
				key := e.Item.ID
				if key == "" {
					key = e.Item.CallID
				}
				st := tools[key]
				args := e.Item.Arguments
				if args == "" && st != nil {
					args = st.args.String()
				}
				if args == "" {
					args = "{}"
				}
				id := e.Item.CallID
				if id == "" && st != nil {
					id = st.id
				}
				send(StreamEvent{Type: EventToolCall, ToolCall: &ToolCall{ID: id, Name: e.Item.Name, Arguments: args}})
				delete(tools, key)
			}
		case "response.output_text.delta":
			send(StreamEvent{Type: EventTextDelta, Text: e.Delta})
		case "response.reasoning_summary_text.delta", "response.reasoning_text.delta":
			if e.Delta != "" {
				send(StreamEvent{Type: EventReasoningDelta, Text: e.Delta})
			}
		case "response.completed":
			var usage Usage
			if e.Response != nil {
				u := e.Response.Usage
				usage = WithTotal(domain.ProtocolOpenAIResponses, Usage{
					InputTokens:     u.InputTokens,
					OutputTokens:    u.OutputTokens,
					CacheReadTokens: u.InputTokensDetails.CachedTokens,
					ReasoningTokens: u.OutputTokensDetails.ReasoningTokens,
				})
			}
			send(StreamEvent{Type: EventUsage, Usage: &usage})
			send(StreamEvent{Type: EventDone})
		case "response.failed", "error":
			msg := "response failed"
			switch {
			case e.Response != nil && e.Response.Error != nil && e.Response.Error.Message != "":
				msg = e.Response.Error.Message
			case e.Message != "":
				msg = e.Message
			case e.Error != nil && e.Error.Message != "":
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
