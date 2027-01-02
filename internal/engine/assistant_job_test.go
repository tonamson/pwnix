package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/providers"
	"pwnix/internal/queue"
	"pwnix/internal/store"
)

func seedAssistantTurnThread(t *testing.T, h *harness, threadID, contextJSON string) {
	t.Helper()
	require.NoError(t, h.st.CreateAssistantThread(h.ctx, domain.AssistantThread{
		ID: threadID, Title: "Assistant " + threadID, ContextJSON: contextJSON,
		CreatedAt: *h.now, UpdatedAt: *h.now,
	}))
}

func seedAssistantTurnMessage(t *testing.T, h *harness, threadID, messageID, role, contentJSON, contextJSON string) domain.AssistantMessage {
	t.Helper()
	msg := domain.AssistantMessage{
		ID: messageID, ThreadID: threadID, Role: role,
		ContentJSON: contentJSON, ContextJSON: contextJSON, CreatedAt: *h.now,
	}
	require.NoError(t, h.st.AppendAssistantMessage(h.ctx, msg))
	return msg
}

func assistantTurnMessages(t *testing.T, h *harness, threadID string) []domain.AssistantMessage {
	t.Helper()
	messages, _, err := h.st.ListAssistantMessages(h.ctx, threadID, 50, nil)
	require.NoError(t, err)
	return messages
}

func assistantTurnReplyEvent(t *testing.T, h *harness) map[string]any {
	t.Helper()
	events, err := h.st.ListEvents(h.ctx, nil, 0, 1000)
	require.NoError(t, err)
	for _, ev := range events {
		if ev.Kind != "assistant_reply" {
			continue
		}
		require.Equal(t, domain.EventActorAssistant, ev.ActorType)
		var payload map[string]any
		require.NoError(t, json.Unmarshal([]byte(ev.PayloadJSON), &payload))
		return payload
	}
	t.Fatalf("assistant_reply event not found")
	return nil
}

func assistantJobToolOutputs(req gateway.CallRequest) []string {
	var out []string
	for _, message := range req.Req.Messages {
		for _, part := range message.Content {
			if part.Type == "tool_result" {
				out = append(out, part.Output)
			}
		}
	}
	return out
}

func callText(req gateway.CallRequest) string {
	var b strings.Builder
	for _, message := range req.Req.Messages {
		for _, part := range message.Content {
			b.WriteString(part.Text)
			b.WriteString(part.Output)
		}
	}
	return b.String()
}

func TestAssistantTurnJobPayloadValidation(t *testing.T) {
	h := newHarness(t)
	_, err := h.eng.EnqueueAssistantTurn(h.ctx, "", "msg")
	require.Error(t, err)
	_, err = h.eng.EnqueueAssistantTurn(h.ctx, "thread", "")
	require.Error(t, err)
	_, err = h.eng.EnqueueAssistantTurn(h.ctx, "thread", strings.Repeat("m", 129))
	require.Error(t, err)

	for name, payload := range map[string]string{
		"missing message": `{"thread_id":"th"}`,
		"missing thread":  `{"message_id":"msg"}`,
		"unknown field":   `{"thread_id":"th","message_id":"msg","extra":true}`,
		"trailing data":   `{"thread_id":"th","message_id":"msg"} {}`,
		"blank id":        `{"thread_id":" ","message_id":"msg"}`,
	} {
		t.Run(name, func(t *testing.T) {
			err := h.eng.HandleJob(h.ctx, queue.Job{Kind: JobKindAssistantTurn, Payload: []byte(payload)})
			require.Error(t, err)
		})
	}
}

func TestAssistantTurnJobDispatchPersistsReplyAndSanitizedEvent(t *testing.T) {
	h := newHarness(t)
	seedAssistantTurnThread(t, h, "th-turn", `{"page_path":"/runs","locale":"en"}`)
	seedAssistantTurnMessage(t, h, "th-turn", "msg-turn", domain.AssistantRoleOperator,
		`{"text":"What is the site overview?"}`, `{"page_path":"/runs","engagement_id":"eng-1"}`)

	h.gw.script = func(req gateway.CallRequest, idx int) (gateway.CallResult, error) {
		switch idx {
		case 0:
			return gateway.CallResult{
				ToolCalls:     []providers.ToolCall{{ID: "call-1", Name: "get_site_overview", Arguments: `{}`}},
				UsageRecordID: 11, StopReason: "tool_calls", Attempts: 1,
			}, nil
		case 1:
			return gateway.CallResult{
				Text:          `{"text":"Here is the site overview.","citations":[{"label":"Runs","href":"/runs"}]}`,
				UsageRecordID: 12, StopReason: "stop", Attempts: 1,
			}, nil
		default:
			return gateway.CallResult{}, errors.New("unexpected assistant call")
		}
	}

	jobID, err := h.eng.EnqueueAssistantTurn(h.ctx, "th-turn", "msg-turn")
	require.NoError(t, err)
	require.NotEmpty(t, jobID)
	job := h.claimJob("test-worker")
	require.Equal(t, JobKindAssistantTurn, job.Kind)
	var payload AssistantTurnPayload
	require.NoError(t, json.Unmarshal(job.Payload, &payload))
	require.Equal(t, AssistantTurnPayload{ThreadID: "th-turn", MessageID: "msg-turn"}, payload)
	require.NoError(t, h.eng.HandleJob(h.ctx, *job))

	require.Equal(t, []string{agents.RoleAssistant}, h.router.roleList())
	calls := h.gw.snapshot()
	require.Len(t, calls, 2)
	for _, call := range calls {
		require.Equal(t, agents.RoleAssistant, call.AgentRole)
		require.Equal(t, agents.AssistantPromptVersion, call.PromptVersion)
		require.Empty(t, call.RunID)
		require.Empty(t, call.NodeID)
		require.Equal(t, 8192, call.Req.MaxTokens)
		require.Equal(t, domain.TrajectorySourceAssistant, call.ThreadSource)
		require.Equal(t, "th-turn", call.ThreadID)
		require.Empty(t, call.EngagementID)
	}
	require.Contains(t, callText(calls[0]), "What is the site overview?")
	outputs := assistantJobToolOutputs(calls[1])
	require.Len(t, outputs, 1)
	require.Contains(t, outputs[0], "<<<UNTRUSTED:")
	require.Contains(t, outputs[0], "generated_at")

	messages := assistantTurnMessages(t, h, "th-turn")
	require.Len(t, messages, 2)
	require.Equal(t, domain.AssistantRoleOperator, messages[0].Role)
	require.Equal(t, "msg-turn", messages[0].ID)
	require.Equal(t, domain.AssistantRoleAssistant, messages[1].Role)
	require.Equal(t, "12", messages[1].UsageRecordID)
	var content map[string]any
	require.NoError(t, json.Unmarshal([]byte(messages[1].ContentJSON), &content))
	require.Equal(t, "Here is the site overview.", content["text"])
	require.Len(t, content["citations"], 1)

	event := assistantTurnReplyEvent(t, h)
	require.Equal(t, "th-turn", event["thread_id"])
	require.Equal(t, "msg-turn", event["message_id"])
	require.Equal(t, messages[1].ID, event["reply_message_id"])
	require.Equal(t, domain.AssistantRoleAssistant, event["role"])
	require.Equal(t, []any{"engagement_id", "page_path"}, event["context_keys"])
	require.EqualValues(t, len([]rune("Here is the site overview.")), event["text_length"])
	require.EqualValues(t, 1, event["tool_calls_count"])
	require.EqualValues(t, 1, event["citation_count"])
	eventJSON, err := json.Marshal(event)
	require.NoError(t, err)
	require.NotContains(t, string(eventJSON), "Here is the site overview")
	require.NotContains(t, string(eventJSON), "generated_at")
	require.NotContains(t, string(eventJSON), "test-worker")
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

func TestAssistantTurnDuplicateJobAppendsSingleReply(t *testing.T) {
	h := newHarness(t)
	seedAssistantTurnThread(t, h, "th-dup", `{"locale":"en"}`)
	seedAssistantTurnMessage(t, h, "th-dup", "msg-dup", domain.AssistantRoleOperator, `{"text":"hello"}`, "")
	h.gw.script = func(req gateway.CallRequest, idx int) (gateway.CallResult, error) {
		return gateway.CallResult{Text: "only one reply", UsageRecordID: 21, StopReason: "stop"}, nil
	}

	require.NoError(t, h.eng.ExecuteAssistantTurn(h.ctx, "th-dup", "msg-dup"))
	require.NoError(t, h.eng.ExecuteAssistantTurn(h.ctx, "th-dup", "msg-dup"))

	messages := assistantTurnMessages(t, h, "th-dup")
	require.Len(t, messages, 2)
	require.Equal(t, domain.AssistantRoleAssistant, messages[1].Role)
	require.Len(t, h.gw.snapshot(), 1)
	events, err := h.st.ListEvents(h.ctx, nil, 0, 1000)
	require.NoError(t, err)
	require.Equal(t, 1, eventCount(events, "assistant_reply"))
}

func TestAssistantTurnContextFallsBackToThread(t *testing.T) {
	h := newHarness(t)
	seedAssistantTurnThread(t, h, "th-ctx", `{"page_path":"/runs","locale":"vi"}`)
	seedAssistantTurnMessage(t, h, "th-ctx", "msg-ctx", domain.AssistantRoleOperator, `{"text":"where am I?"}`, "")
	h.gw.script = func(req gateway.CallRequest, idx int) (gateway.CallResult, error) {
		return gateway.CallResult{Text: "on the runs page", UsageRecordID: 31, StopReason: "stop"}, nil
	}

	require.NoError(t, h.eng.ExecuteAssistantTurn(h.ctx, "th-ctx", "msg-ctx"))
	calls := h.gw.snapshot()
	require.Len(t, calls, 1)
	require.Contains(t, callText(calls[0]), "page_path: /runs")
	require.Contains(t, callText(calls[0]), "locale: vi")
}

func TestAssistantTurnCompletionIsAtomicOnEventFailure(t *testing.T) {
	h := newHarness(t)
	seedAssistantTurnThread(t, h, "th-atomic", `{"locale":"en"}`)
	seedAssistantTurnMessage(t, h, "th-atomic", "msg-atomic", domain.AssistantRoleOperator, `{"text":"create a campaign"}`, "")
	h.gw.script = func(req gateway.CallRequest, idx int) (gateway.CallResult, error) {
		if idx%2 == 0 {
			return gateway.CallResult{
				ToolCalls:     []providers.ToolCall{{ID: fmt.Sprintf("propose-%d", idx), Name: "propose_create_engagement", Arguments: `{"name":"Atomic Campaign","environment":"lab"}`}},
				UsageRecordID: int64(60 + idx), StopReason: "tool_calls", Attempts: 1,
			}, nil
		}
		return gateway.CallResult{Text: "Proposal ready for review.", UsageRecordID: int64(60 + idx), StopReason: "stop"}, nil
	}
	_, err := h.st.DB().ExecContext(h.ctx, `CREATE TRIGGER fail_assistant_reply BEFORE INSERT ON events
		WHEN NEW.kind='assistant_reply' BEGIN SELECT RAISE(ABORT, 'forced reply event failure'); END`)
	require.NoError(t, err)

	err = h.eng.ExecuteAssistantTurn(h.ctx, "th-atomic", "msg-atomic")
	require.Error(t, err)
	require.Contains(t, err.Error(), "persist assistant reply")
	messages := assistantTurnMessages(t, h, "th-atomic")
	require.Len(t, messages, 1, "reply insert must roll back with the failed event")
	events, listErr := h.st.ListEvents(h.ctx, nil, 0, 1000)
	require.NoError(t, listErr)
	require.False(t, hasEventKind(events, "assistant_reply"))
	actions, listErr := h.st.ListAssistantActionsByThread(h.ctx, "th-atomic", nil, 50)
	require.NoError(t, listErr)
	require.Len(t, actions, 1)
	require.Equal(t, domain.AssistantActionPending, actions[0].Status)
	require.Empty(t, actions[0].ReplyMessageID, "attachment must roll back with the reply")
	require.NoError(t, h.st.VerifyEventChain(h.ctx))

	_, err = h.st.DB().ExecContext(h.ctx, `DROP TRIGGER fail_assistant_reply`)
	require.NoError(t, err)
	require.NoError(t, h.eng.ExecuteAssistantTurn(h.ctx, "th-atomic", "msg-atomic"))

	messages = assistantTurnMessages(t, h, "th-atomic")
	require.Len(t, messages, 2)
	require.Equal(t, domain.AssistantRoleAssistant, messages[1].Role)
	events, listErr = h.st.ListEvents(h.ctx, nil, 0, 1000)
	require.NoError(t, listErr)
	require.Equal(t, 1, eventCount(events, "assistant_reply"))
	actions, listErr = h.st.ListAssistantActionsByThread(h.ctx, "th-atomic", nil, 50)
	require.NoError(t, listErr)
	require.Len(t, actions, 1)
	require.Equal(t, messages[1].ID, actions[0].ReplyMessageID)
	require.NoError(t, h.st.VerifyEventChain(h.ctx))

	callsBefore := len(h.gw.snapshot())
	require.NoError(t, h.eng.ExecuteAssistantTurn(h.ctx, "th-atomic", "msg-atomic"))
	require.Len(t, h.gw.snapshot(), callsBefore, "redelivery after completion must not call the model")
	require.Equal(t, 2, len(assistantTurnMessages(t, h, "th-atomic")))
}

func TestAssistantTurnConcurrentDuplicatesRunModelOnce(t *testing.T) {
	h := newHarness(t)
	seedAssistantTurnThread(t, h, "th-conc", `{"locale":"en"}`)
	seedAssistantTurnMessage(t, h, "th-conc", "msg-conc", domain.AssistantRoleOperator, `{"text":"concurrent hello"}`, "")
	var modelCalls atomic.Int32
	h.gw.script = func(req gateway.CallRequest, idx int) (gateway.CallResult, error) {
		modelCalls.Add(1)
		time.Sleep(25 * time.Millisecond)
		return gateway.CallResult{Text: "one concurrent reply", UsageRecordID: 81, StopReason: "stop"}, nil
	}

	start := make(chan struct{})
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs <- h.eng.ExecuteAssistantTurn(h.ctx, "th-conc", "msg-conc")
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}

	require.EqualValues(t, 1, modelCalls.Load(), "concurrent duplicate must not call the model twice")
	messages := assistantTurnMessages(t, h, "th-conc")
	require.Len(t, messages, 2)
	events, err := h.st.ListEvents(h.ctx, nil, 0, 1000)
	require.NoError(t, err)
	require.Equal(t, 1, eventCount(events, "assistant_reply"))
	actions, err := h.st.ListAssistantActionsByThread(h.ctx, "th-conc", nil, 50)
	require.NoError(t, err)
	require.Empty(t, actions)
	require.NoError(t, h.st.VerifyEventChain(h.ctx))
}

type assistantBlockingGateway struct {
	calls atomic.Int32
}

func (g *assistantBlockingGateway) Call(ctx context.Context, req gateway.CallRequest) (gateway.CallResult, error) {
	g.calls.Add(1)
	<-ctx.Done()
	return gateway.CallResult{}, ctx.Err()
}

func TestAssistantTurnTimeoutLeavesNoReply(t *testing.T) {
	h := newHarness(t)
	seedAssistantTurnThread(t, h, "th-timeout", `{"locale":"en"}`)
	seedAssistantTurnMessage(t, h, "th-timeout", "msg-timeout", domain.AssistantRoleOperator, `{"text":"slow question"}`, "")
	gw := &assistantBlockingGateway{}
	h.eng.Agents = agents.NewSet(gw)

	// The deadline must be long enough that execution reaches the (blocking)
	// gateway call before it expires, even under the ~10x slowdown of the race
	// detector; the gateway then blocks on ctx.Done() so the turn still times
	// out and leaves no reply. 100ms was too tight under -race (the pre-call DB
	// setup alone exceeded it, so gw.calls stayed 0).
	ctx, cancel := context.WithTimeout(h.ctx, 2*time.Second)
	defer cancel()
	err := h.eng.ExecuteAssistantTurn(ctx, "th-timeout", "msg-timeout")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.EqualValues(t, 1, gw.calls.Load())

	messages := assistantTurnMessages(t, h, "th-timeout")
	require.Len(t, messages, 1)
	require.Equal(t, domain.AssistantRoleOperator, messages[0].Role)
	events, listErr := h.st.ListEvents(h.ctx, nil, 0, 1000)
	require.NoError(t, listErr)
	require.False(t, hasEventKind(events, "assistant_reply"))
}

func TestAssistantTurnHistoryKeepsRequestWithinPromptWindow(t *testing.T) {
	for _, newer := range []int{40, 45, 49} {
		t.Run(fmt.Sprintf("%d-newer-messages", newer), func(t *testing.T) {
			h := newHarness(t)
			base := *h.now
			threadID := fmt.Sprintf("th-window-%d", newer)
			messageID := fmt.Sprintf("msg-window-%d", newer)
			seedAssistantTurnThread(t, h, threadID, `{"locale":"en"}`)
			seedAssistantTurnMessage(t, h, threadID, messageID, domain.AssistantRoleOperator, `{"text":"oldest operator question"}`, "")
			for i := 0; i < newer; i++ {
				require.NoError(t, h.st.AppendAssistantMessage(h.ctx, domain.AssistantMessage{
					ID:          fmt.Sprintf("later-%d-%02d", newer, i),
					ThreadID:    threadID,
					Role:        domain.AssistantRoleOperator,
					ContentJSON: fmt.Sprintf(`{"text":"later message %d"}`, i),
					CreatedAt:   base.Add(time.Duration(i+1) * time.Nanosecond),
				}))
			}
			h.gw.script = func(req gateway.CallRequest, idx int) (gateway.CallResult, error) {
				return gateway.CallResult{Text: "answered the request", UsageRecordID: 71, StopReason: "stop"}, nil
			}

			require.NoError(t, h.eng.ExecuteAssistantTurn(h.ctx, threadID, messageID))
			calls := h.gw.snapshot()
			require.Len(t, calls, 1)
			require.NotEmpty(t, calls[0].Req.Messages)
			last := calls[0].Req.Messages[len(calls[0].Req.Messages)-1]
			require.Equal(t, providers.RoleUser, last.Role)
			require.Contains(t, callText(calls[0]), "oldest operator question")
			require.Equal(t, 1, strings.Count(callText(calls[0]), "oldest operator question"))
		})
	}
}

func TestAssistantTurnProposalStaysPendingAndToolOutputIsUntrusted(t *testing.T) {
	h := newHarness(t)
	seedAssistantTurnThread(t, h, "th-action", `{"page_path":"/runs","locale":"en"}`)
	seedAssistantTurnMessage(t, h, "th-action", "msg-action", domain.AssistantRoleOperator,
		`{"text":"create a campaign"}`, `{"page_path":"/engagements","engagement_id":"eng-1"}`)
	engagementsBefore, err := h.st.ListEngagements(h.ctx)
	require.NoError(t, err)

	h.gw.script = func(req gateway.CallRequest, idx int) (gateway.CallResult, error) {
		switch idx {
		case 0:
			return gateway.CallResult{
				ToolCalls: []providers.ToolCall{
					{ID: "read-1", Name: "get_site_overview", Arguments: `{}`},
					{ID: "propose-1", Name: "propose_create_engagement", Arguments: `{"name":"New Campaign","client":"Acme","environment":"lab"}`},
				},
				UsageRecordID: 41, StopReason: "tool_calls", Attempts: 1,
			}, nil
		case 1:
			return gateway.CallResult{Text: "I prepared a proposal for your review.", UsageRecordID: 42, StopReason: "stop"}, nil
		default:
			return gateway.CallResult{}, errors.New("unexpected assistant call")
		}
	}

	require.NoError(t, h.eng.ExecuteAssistantTurn(h.ctx, "th-action", "msg-action"))
	calls := h.gw.snapshot()
	require.Len(t, calls, 2)
	outputs := assistantJobToolOutputs(calls[1])
	require.Len(t, outputs, 2)
	for _, output := range outputs {
		require.Contains(t, output, "<<<UNTRUSTED:")
	}

	actions, err := h.st.ListAssistantActionsByThread(h.ctx, "th-action", nil, 50)
	require.NoError(t, err)
	require.Len(t, actions, 1)
	action := actions[0]
	require.Equal(t, domain.AssistantActionPending, action.Status)
	require.Equal(t, domain.AssistantActionEngagementCreate, action.ActionType)
	require.Equal(t, "msg-action", action.RequestMessageID)
	messages := assistantTurnMessages(t, h, "th-action")
	require.Len(t, messages, 2)
	require.Equal(t, messages[1].ID, action.ReplyMessageID)
	require.JSONEq(t, `{"engagement_id":"eng-1","page_path":"/engagements"}`, action.ContextJSON)
	require.True(t, action.ConfirmedAt.IsZero())

	engagementsAfter, err := h.st.ListEngagements(h.ctx)
	require.NoError(t, err)
	require.Equal(t, engagementsBefore, engagementsAfter)
	require.NoError(t, h.st.VerifyEventChain(h.ctx))

	events, err := h.st.ListEvents(h.ctx, nil, 0, 1000)
	require.NoError(t, err)
	for _, ev := range events {
		if ev.Kind == "assistant_action_proposed" {
			require.Equal(t, domain.EventActorAssistant, ev.ActorType)
			require.NotContains(t, ev.PayloadJSON, "New Campaign")
			require.NotContains(t, ev.PayloadJSON, "Acme")
			require.NotContains(t, ev.PayloadJSON, `"payload_json"`)
		}
	}
}

func TestAssistantTurnModelFailureKeepsProposalPendingAndNoReply(t *testing.T) {
	h := newHarness(t)
	seedAssistantTurnThread(t, h, "th-fail", `{"locale":"en"}`)
	seedAssistantTurnMessage(t, h, "th-fail", "msg-fail", domain.AssistantRoleOperator, `{"text":"create a campaign"}`, "")
	h.gw.script = func(req gateway.CallRequest, idx int) (gateway.CallResult, error) {
		switch idx {
		case 0:
			return gateway.CallResult{
				ToolCalls:     []providers.ToolCall{{ID: "propose-1", Name: "propose_create_engagement", Arguments: `{"name":"Failed Campaign","environment":"lab"}`}},
				UsageRecordID: 51, StopReason: "tool_calls", Attempts: 1,
			}, nil
		default:
			return gateway.CallResult{UsageRecordID: 52, Attempts: 1}, errors.New("provider unavailable")
		}
	}

	err := h.eng.ExecuteAssistantTurn(h.ctx, "th-fail", "msg-fail")
	require.Error(t, err)
	messages := assistantTurnMessages(t, h, "th-fail")
	require.Len(t, messages, 1)
	require.Equal(t, domain.AssistantRoleOperator, messages[0].Role)

	events, listErr := h.st.ListEvents(h.ctx, nil, 0, 1000)
	require.NoError(t, listErr)
	require.False(t, hasEventKind(events, "assistant_reply"))
	actions, err := h.st.ListAssistantActionsByThread(h.ctx, "th-fail", nil, 50)
	require.NoError(t, err)
	require.Len(t, actions, 1)
	require.Equal(t, domain.AssistantActionPending, actions[0].Status)
	require.Empty(t, actions[0].ReplyMessageID)
	for _, ev := range events {
		if ev.Kind == "assistant_action_proposed" {
			require.NotContains(t, ev.PayloadJSON, "Failed Campaign")
		}
	}
}

func TestAssistantTurnValidationAndMissingProviderFailCleanly(t *testing.T) {
	h := newHarness(t)
	seedAssistantTurnThread(t, h, "th-a", `{"locale":"en"}`)
	seedAssistantTurnThread(t, h, "th-b", `{"locale":"en"}`)
	seedAssistantTurnMessage(t, h, "th-a", "msg-ok", domain.AssistantRoleOperator, `{"text":"hello"}`, "")
	seedAssistantTurnMessage(t, h, "th-b", "msg-other", domain.AssistantRoleOperator, `{"text":"hello"}`, "")
	seedAssistantTurnMessage(t, h, "th-a", "msg-assistant", domain.AssistantRoleAssistant, `{"text":"hi"}`, "")

	err := h.eng.ExecuteAssistantTurn(h.ctx, "th-a", "msg-other")
	require.Error(t, err)
	err = h.eng.ExecuteAssistantTurn(h.ctx, "th-a", "msg-assistant")
	require.Error(t, err)
	require.Contains(t, err.Error(), "operator message")
	err = h.eng.ExecuteAssistantTurn(h.ctx, "th-a", "missing-message")
	require.ErrorIs(t, err, store.ErrNotFound)
	err = h.eng.ExecuteAssistantTurn(h.ctx, "missing-thread", "msg-ok")
	require.ErrorIs(t, err, store.ErrNotFound)
	require.Empty(t, h.gw.snapshot())

	t.Run("nil router", func(t *testing.T) {
		h.eng.Router = nil
		err := h.eng.ExecuteAssistantTurn(h.ctx, "th-a", "msg-ok")
		require.Error(t, err)
		require.Contains(t, err.Error(), "router")
		require.Empty(t, h.gw.snapshot())
	})

	t.Run("nil agents", func(t *testing.T) {
		h.eng.Agents = nil
		err := h.eng.ExecuteAssistantTurn(h.ctx, "th-a", "msg-ok")
		require.Error(t, err)
		require.Contains(t, err.Error(), "agents")
		require.Empty(t, h.gw.snapshot())
	})

	messages := assistantTurnMessages(t, h, "th-a")
	require.Len(t, messages, 2, "only the seeded operator and assistant messages persist")
}

func TestExecuteAssistantContinuationRunsFollowUpTurn(t *testing.T) {
	h := newHarness(t)
	seedAssistantTurnThread(t, h, "th-cont", `{"locale":"en"}`)
	seedAssistantTurnMessage(t, h, "th-cont", "op-1", domain.AssistantRoleOperator, `{"text":"start a run"}`, "")

	h.gw.script = func(req gateway.CallRequest, idx int) (gateway.CallResult, error) {
		return gateway.CallResult{Text: `{"text":"Run started, watching it now."}`, UsageRecordID: 31, StopReason: "stop"}, nil
	}

	note := `The operator just confirmed and executed the action card "run_start". Result: run_id=run-9; Continue the task now.`
	require.NoError(t, h.eng.ExecuteAssistantContinuation(h.ctx, "th-cont", "act-1", note))

	messages := assistantTurnMessages(t, h, "th-cont")
	require.Len(t, messages, 2)
	require.Equal(t, domain.AssistantRoleAssistant, messages[1].Role)
	var content map[string]any
	require.NoError(t, json.Unmarshal([]byte(messages[1].ContentJSON), &content))
	require.Equal(t, "Run started, watching it now.", content["text"])

	// The continuation note reached the model as the final user turn.
	snap := h.gw.snapshot()
	require.NotEmpty(t, snap)
	require.Contains(t, callText(snap[len(snap)-1]), "run_id=run-9")

	// The reply event is keyed on the action id so redelivery dedupes.
	event := assistantTurnReplyEvent(t, h)
	require.Equal(t, "action:act-1", event["message_id"])

	// Idempotent: a duplicate continuation for the same action adds no reply.
	require.NoError(t, h.eng.ExecuteAssistantContinuation(h.ctx, "th-cont", "act-1", note))
	require.Len(t, assistantTurnMessages(t, h, "th-cont"), 2)
}

func TestExecuteAssistantContinuationValidationAndDispatch(t *testing.T) {
	h := newHarness(t)
	require.Error(t, h.eng.ExecuteAssistantContinuation(h.ctx, "", "act", "note"))
	require.Error(t, h.eng.ExecuteAssistantContinuation(h.ctx, "th", "", "note"))
	require.Error(t, h.eng.ExecuteAssistantContinuation(h.ctx, "th", "act", ""))

	_, err := h.eng.EnqueueAssistantContinuation(h.ctx, "", "act", "note")
	require.Error(t, err)
	_, err = h.eng.EnqueueAssistantContinuation(h.ctx, "th", "", "note")
	require.Error(t, err)
	_, err = h.eng.EnqueueAssistantContinuation(h.ctx, "th", "act", "")
	require.Error(t, err)

	for name, payload := range map[string]string{
		"missing thread": `{"action_id":"a","note":"n"}`,
		"missing action": `{"thread_id":"t","note":"n"}`,
		"invalid json":   `{`,
	} {
		t.Run(name, func(t *testing.T) {
			require.Error(t, h.eng.HandleJob(h.ctx, queue.Job{Kind: JobKindAssistantContinue, Payload: []byte(payload)}))
		})
	}
}
