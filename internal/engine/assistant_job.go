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
	"sync"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

const (
	assistantTurnTimeout      = 120 * time.Second
	assistantTurnHistoryLimit = 40
	// assistantTurnIterations bounds tool-call rounds per assistant turn. 6 was
	// too low: the assistant reads several read-only tools (site overview, list
	// engagements, get engagement/policy/approvals/runs) before it can propose an
	// action, so multi-step asks (e.g. "start a run") exhausted the budget and
	// failed with "exceeded max iterations" before proposing anything. 20 leaves
	// headroom for reads + several propose cards and still fits assistantTurnTimeout
	// at ~4s/iteration. ponytail: raise with the timeout if slower models stall.
	assistantTurnIterations = 20
)

// assistantTurnLock serializes one request's turn inside this process so two
// concurrent duplicate deliveries do not both call the model. Cross-process
// duplicates still rely on CompleteAssistantTurn's transaction.
type assistantTurnLock struct {
	mu   sync.Mutex
	refs int
}

var (
	assistantTurnLocksMu sync.Mutex
	assistantTurnLocks   = map[string]*assistantTurnLock{}
)

func lockAssistantTurn(key string) func() {
	assistantTurnLocksMu.Lock()
	lock := assistantTurnLocks[key]
	if lock == nil {
		lock = &assistantTurnLock{}
		assistantTurnLocks[key] = lock
	}
	lock.refs++
	assistantTurnLocksMu.Unlock()
	lock.mu.Lock()
	return func() {
		lock.mu.Unlock()
		assistantTurnLocksMu.Lock()
		lock.refs--
		if lock.refs == 0 {
			delete(assistantTurnLocks, key)
		}
		assistantTurnLocksMu.Unlock()
	}
}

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
// without a second model call once the request's assistant reply is durable.
func (e *Engine) ExecuteAssistantTurn(ctx context.Context, threadID, messageID string) error {
	if e == nil || e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	threadID = strings.TrimSpace(threadID)
	messageID = strings.TrimSpace(messageID)
	if threadID == "" || messageID == "" {
		return errors.New("engine: assistant_turn requires thread_id and message_id")
	}
	unlock := lockAssistantTurn(fmt.Sprintf("%p|%s|%s", e.Store, threadID, messageID))
	defer unlock()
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
	answered, err := e.Store.AssistantReplyExists(ctx, thread.ID, message.ID)
	if err != nil {
		return err
	}
	if answered {
		return nil
	}
	if !assistantHistoryHasMessage(history, message.ID) {
		history = append(history, *message)
	}
	return e.completeAssistantReply(ctx, *thread, history, assistantReplyParams{
		requestMessageID: message.ID,
		contextJSON:      contextJSON,
		contextKeys:      contextKeys,
		notBefore:        message.CreatedAt,
	})
}

// ExecuteAssistantContinuation runs one assistant turn that was not triggered by
// a new operator message: after an operator confirms an action card, the turn
// continues the conversation automatically. actionID keys the idempotent
// dedupe, and continuationNote is appended as the final trusted user turn so the
// model keeps working (reads status, reports the outcome, proposes next steps)
// without waiting for the operator to type again. It only reads and may create
// new pending proposals; it never confirms or executes an action.
func (e *Engine) ExecuteAssistantContinuation(ctx context.Context, threadID, actionID, continuationNote string) error {
	if e == nil || e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	threadID = strings.TrimSpace(threadID)
	actionID = strings.TrimSpace(actionID)
	continuationNote = strings.TrimSpace(continuationNote)
	if threadID == "" || actionID == "" {
		return errors.New("engine: assistant continuation requires thread_id and action_id")
	}
	if continuationNote == "" {
		return errors.New("engine: assistant continuation requires a note")
	}
	requestKey := assistantContinuationRequestKey(actionID)
	unlock := lockAssistantTurn(fmt.Sprintf("%p|%s|%s", e.Store, threadID, requestKey))
	defer unlock()
	thread, err := e.Store.GetAssistantThread(ctx, threadID)
	if err != nil {
		return err
	}
	contextJSON, err := domain.NormalizeAssistantContext(json.RawMessage(thread.ContextJSON))
	if err != nil {
		return fmt.Errorf("engine: assistant continuation context: %w", err)
	}
	history, _, err := e.Store.ListAssistantMessages(ctx, thread.ID, assistantTurnHistoryLimit, nil)
	if err != nil {
		return err
	}
	return e.completeAssistantReply(ctx, *thread, history, assistantReplyParams{
		requestMessageID: requestKey,
		continuationNote: continuationNote,
		contextJSON:      string(contextJSON),
		contextKeys:      assistantContextKeyNames(string(contextJSON)),
		notBefore:        e.now(),
	})
}

// assistantContinuationRequestKey is the dedupe/request id for a continuation
// turn. It is namespaced so it never collides with a real message id.
func assistantContinuationRequestKey(actionID string) string {
	return "action:" + actionID
}

type assistantReplyParams struct {
	requestMessageID string
	continuationNote string
	contextJSON      string
	contextKeys      []string
	notBefore        time.Time
}

// completeAssistantReply runs the model for one assistant turn and persists the
// reply with an idempotent dedupe keyed on requestMessageID. It is shared by a
// normal operator-triggered turn and an action-confirmation continuation turn.
func (e *Engine) completeAssistantReply(ctx context.Context, thread domain.AssistantThread, history []domain.AssistantMessage, p assistantReplyParams) error {
	answered, err := e.Store.AssistantReplyExists(ctx, thread.ID, p.requestMessageID)
	if err != nil {
		return err
	}
	if answered {
		return nil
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
	streamWriter := newStreamProgressWriter(e.Store, e.now, store.ChatSourceAssistant, thread.ID, p.requestMessageID)
	streamWriter.start(ctx)
	req := agents.AssistantRequest{
		Call: agents.CallContext{
			Profile:      route.Profile,
			Creds:        route.Creds,
			Model:        route.Model,
			ThreadSource: domain.TrajectorySourceAssistant,
			ThreadID:     thread.ID,
		},
		Stream:       streamWriter.sink(),
		Thread:       thread,
		Messages:     history,
		ContextJSON:  p.contextJSON,
		ToolGuidance: e.assistantToolGuidance(turnCtx),
		Tools: &assistantTools{
			engine:           e,
			threadID:         thread.ID,
			requestMessageID: p.requestMessageID,
			contextJSON:      p.contextJSON,
			redactor:         e.redactor().Clone(),
		},
		Nonce:            e.newNonce(),
		MaxIterations:    assistantTurnIterations,
		ContinuationNote: p.continuationNote,
	}
	agentSet := *e.Agents
	if e.Now != nil {
		agentSet.Now = e.Now
	}
	reply, err := agentSet.AssistantRespond(turnCtx, req)
	if err != nil {
		// Assistant failures intentionally leave no reply so a pending proposal
		// stays resumable (see TestAssistantTurnModelFailureKeepsProposalPending).
		streamWriter.finish(store.StreamStatusError, "", "")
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
	if !p.notBefore.IsZero() && !replyAt.After(p.notBefore) {
		replyAt = p.notBefore.Add(time.Nanosecond)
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
	payload := map[string]any{
		"thread_id":        thread.ID,
		"message_id":       p.requestMessageID,
		"reply_message_id": replyMessageID,
		"role":             domain.AssistantRoleAssistant,
		"context_keys":     p.contextKeys,
		"text_length":      len([]rune(reply.Text)),
		"tool_calls_count": len(reply.ToolCalls),
		"citation_count":   len(reply.Citations),
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("engine: encode assistant_reply event: %w", err)
	}
	if _, err := e.Store.CompleteAssistantTurn(ctx, replyMessage, p.requestMessageID, domain.Event{
		Ts:          e.now(),
		Kind:        "assistant_reply",
		ActorType:   domain.EventActorAssistant,
		ActorID:     thread.ID,
		PayloadJSON: string(payloadJSON),
	}); err != nil {
		streamWriter.finish(store.StreamStatusError, "", "")
		return fmt.Errorf("engine: persist assistant reply: %w", err)
	}
	streamWriter.finish(store.StreamStatusDone, reply.Text, reply.Reasoning)
	return nil
}

// assistantContextKeyNames returns the sorted whitelisted context keys present
// in a normalized context JSON object.
func assistantContextKeyNames(contextJSON string) []string {
	values := map[string]string{}
	if err := json.Unmarshal([]byte(contextJSON), &values); err != nil {
		return []string{}
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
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

func assistantHistoryHasMessage(messages []domain.AssistantMessage, messageID string) bool {
	for _, m := range messages {
		if m.ID == messageID {
			return true
		}
	}
	return false
}
