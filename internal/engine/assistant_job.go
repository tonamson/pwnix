package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"rtresearch/internal/agents"
	"rtresearch/internal/domain"
)

const (
	assistantTurnTimeout      = 120 * time.Second
	assistantTurnHistoryLimit = 50
	assistantTurnIterations   = 6
)

// decodeAssistantTurnJobPayload strictly decodes and validates an
// assistant_turn queue payload: no unknown fields, no trailing JSON and
// non-empty bounded ids.
func decodeAssistantTurnJobPayload(raw []byte) (AssistantTurnPayload, error) {
	var p AssistantTurnPayload
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return p, fmt.Errorf("engine: decode assistant_turn job payload: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return p, errors.New("engine: decode assistant_turn job payload: unexpected trailing data")
	}
	if err := validateAssistantTurnID("thread_id", p.ThreadID); err != nil {
		return p, err
	}
	if err := validateAssistantTurnID("message_id", p.MessageID); err != nil {
		return p, err
	}
	return p, nil
}

func validateAssistantTurnID(field, value string) error {
	if value == "" {
		return fmt.Errorf("engine: assistant_turn requires %s", field)
	}
	if strings.TrimSpace(value) != value {
		return fmt.Errorf("engine: assistant_turn %s is invalid", field)
	}
	if len(value) > 128 {
		return fmt.Errorf("engine: assistant_turn %s is too long", field)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("engine: assistant_turn %s contains a control character", field)
		}
	}
	return nil
}

// ExecuteAssistantTurn runs one global assistant turn for an already-persisted
// operator message. It only reads data and creates pending action proposals;
// it never confirms or executes an action. A duplicate delivery returns
// without a second model call once an assistant reply follows the request.
func (e *Engine) ExecuteAssistantTurn(ctx context.Context, threadID, messageID string) error {
	if e == nil || e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	threadID = strings.TrimSpace(threadID)
	messageID = strings.TrimSpace(messageID)
	if threadID == "" || messageID == "" {
		return errors.New("engine: assistant_turn requires thread_id and message_id")
	}
	thread, err := e.Store.GetAssistantThread(ctx, threadID)
	if err != nil {
		return err
	}
	message, err := e.Store.GetAssistantMessage(ctx, messageID)
	if err != nil {
		return err
	}
	if message.ThreadID != thread.ID {
		return fmt.Errorf("engine: assistant message %s does not belong to thread %s", message.ID, thread.ID)
	}
	if message.Role != domain.AssistantRoleOperator {
		return fmt.Errorf("engine: assistant turn requires an operator message, got %q", message.Role)
	}
	contextJSON, contextKeys, err := assistantTurnContext(*thread, *message)
	if err != nil {
		return err
	}
	history, _, err := e.Store.ListAssistantMessages(ctx, thread.ID, assistantTurnHistoryLimit, nil)
	if err != nil {
		return err
	}
	answered, err := e.assistantTurnAnswered(ctx, thread.ID, message.ID)
	if err != nil {
		return err
	}
	if answered {
		return nil
	}
	if !assistantHistoryHasMessage(history, message.ID) {
		history = append(history, *message)
	}
	if e.Agents == nil {
		return errors.New("engine: agents are not configured")
	}
	if e.Router == nil {
		return errors.New("engine: router is not configured")
	}

	turnCtx, cancel := context.WithTimeout(ctx, assistantTurnTimeout)
	defer cancel()
	route, err := e.Router.Route(turnCtx, domain.Run{ModelRoutingJSON: "{}"}, agents.RoleAssistant)
	if err != nil {
		return err
	}
	req := agents.AssistantRequest{
		Call: agents.CallContext{
			Profile: route.Profile,
			Creds:   route.Creds,
			Model:   route.Model,
		},
		Thread:      *thread,
		Messages:    history,
		ContextJSON: contextJSON,
		Tools: &assistantTools{
			engine:           e,
			threadID:         thread.ID,
			requestMessageID: message.ID,
			contextJSON:      contextJSON,
			redactor:         e.redactor().Clone(),
		},
		Nonce:         e.newNonce(),
		MaxIterations: assistantTurnIterations,
	}
	agentSet := *e.Agents
	if e.Now != nil {
		agentSet.Now = e.Now
	}
	reply, err := agentSet.AssistantRespond(turnCtx, req)
	if err != nil {
		return fmt.Errorf("engine: assistant turn: %w", err)
	}

	content := strings.TrimSpace(reply.ContentJSON)
	if content == "" || !json.Valid([]byte(content)) {
		encoded, encErr := json.Marshal(map[string]string{"text": reply.Text})
		if encErr != nil {
			return fmt.Errorf("engine: encode assistant reply: %w", encErr)
		}
		content = string(encoded)
	}
	usageID := ""
	if n := len(reply.UsageRecordIDs); n > 0 {
		usageID = strconv.FormatInt(reply.UsageRecordIDs[n-1], 10)
	}
	replyAt := e.now()
	if !replyAt.After(message.CreatedAt) {
		replyAt = message.CreatedAt.Add(time.Nanosecond)
	}
	for _, m := range history {
		if !m.CreatedAt.IsZero() && !replyAt.After(m.CreatedAt) {
			replyAt = m.CreatedAt.Add(time.Nanosecond)
		}
	}
	replyMessageID := uuid.NewString()
	replyMessage := domain.AssistantMessage{
		ID:            replyMessageID,
		ThreadID:      thread.ID,
		Role:          domain.AssistantRoleAssistant,
		ContentJSON:   content,
		UsageRecordID: usageID,
		CreatedAt:     replyAt,
	}
	if err := e.Store.AppendAssistantMessage(ctx, replyMessage); err != nil {
		return fmt.Errorf("engine: append assistant reply: %w", err)
	}
	if err := e.Store.AttachAssistantActionsToReply(ctx, thread.ID, message.ID, replyMessageID); err != nil {
		return fmt.Errorf("engine: attach assistant proposals: %w", err)
	}
	payload := map[string]any{
		"thread_id":        thread.ID,
		"message_id":       message.ID,
		"reply_message_id": replyMessageID,
		"role":             domain.AssistantRoleAssistant,
		"context_keys":     contextKeys,
		"text_length":      len([]rune(reply.Text)),
		"tool_calls_count": len(reply.ToolCalls),
		"citation_count":   len(reply.Citations),
	}
	if err := e.appendEvent(ctx, nil, "", "assistant_reply", domain.EventActorAssistant, thread.ID, payload); err != nil {
		return err
	}
	return nil
}

// assistantTurnContext prefers the operator message context and falls back to
// the thread context. Both are whitelisted by the domain helper.
func assistantTurnContext(thread domain.AssistantThread, message domain.AssistantMessage) (string, []string, error) {
	raw := strings.TrimSpace(message.ContextJSON)
	values := map[string]string{}
	if raw != "" && raw != "null" {
		_ = json.Unmarshal([]byte(raw), &values)
	}
	if len(values) == 0 {
		raw = thread.ContextJSON
	}
	normalized, err := domain.NormalizeAssistantContext(json.RawMessage(raw))
	if err != nil {
		return "", nil, fmt.Errorf("engine: assistant context: %w", err)
	}
	values = map[string]string{}
	if err := json.Unmarshal(normalized, &values); err != nil {
		return "", nil, fmt.Errorf("engine: decode assistant context: %w", err)
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return string(normalized), keys, nil
}

// assistantTurnAnswered reports whether a durable assistant_reply audit event
// already names this request message, which makes a duplicate job a no-op.
func (e *Engine) assistantTurnAnswered(ctx context.Context, threadID, messageID string) (bool, error) {
	events, err := e.Store.ListEventsByKindAndActor(ctx, "assistant_reply", threadID)
	if err != nil {
		return false, err
	}
	for _, ev := range events {
		var payload struct {
			MessageID string `json:"message_id"`
		}
		if err := json.Unmarshal([]byte(ev.PayloadJSON), &payload); err != nil {
			continue
		}
		if payload.MessageID == messageID {
			return true, nil
		}
	}
	return false, nil
}

func assistantHistoryHasMessage(messages []domain.AssistantMessage, messageID string) bool {
	for _, m := range messages {
		if m.ID == messageID {
			return true
		}
	}
	return false
}
