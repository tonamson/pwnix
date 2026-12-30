package engine

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/domain"
)

// agentTurnFailureText turns an internal supervisor/assistant turn error into a
// short, operator-facing explanation.
//
// Without it, a failed turn appended no message to the thread and the chat sat
// silent until a generic ~90s "response timeout", hiding the real cause (model
// tool-step limit, provider error, or an unverified target). The engine already
// logs the raw error; this is only the human-facing surface.
func agentTurnFailureText(err error) string {
	if err == nil {
		return "The agent could not complete this turn."
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "exceeded max iterations"):
		return "The agent reached its tool-step limit for this turn before it could answer. Send another message to continue, or narrow the request."
	case strings.Contains(msg, "not verified in engagement topology"):
		return "A tool target is not in this engagement's verified Network map yet, so tools against it are blocked (fail-closed). Add the target under Network map before running, or re-run once recon has mapped it."
	case strings.Contains(msg, "empty response"):
		return "The AI provider returned an empty response. Try again, or switch the provider/model under AI providers."
	case strings.Contains(msg, "gateway"):
		return "The AI provider call failed. Check the provider profile, API key and model under AI providers, then retry."
	case strings.Contains(msg, "orchestration tool handler is nil"):
		return "Internal error: orchestration tools were not wired for this turn. Retry; if it persists, restart the service."
	default:
		return "The agent could not complete this turn: " + truncateRunes(msg, 300)
	}
}

// agentFailureContentJSON encodes a failure message as thread message content,
// matching the {"text": ...} shape the chat UI renders.
func agentFailureContentJSON(text string) string {
	b, err := json.Marshal(map[string]string{"text": text})
	if err != nil {
		return `{"text":"The agent could not complete this turn."}`
	}
	return string(b)
}

// afterMessages returns a timestamp strictly after every message's CreatedAt so
// an appended reply sorts last, mirroring the success paths.
func afterMessages(base time.Time, times ...time.Time) time.Time {
	at := base
	for _, t := range times {
		if !t.IsZero() && !at.After(t) {
			at = t.Add(time.Nanosecond)
		}
	}
	return at
}

// appendSupervisorFailureMessage best-effort appends a visible system message to
// a supervisor thread when a turn fails, so the chat is never silent.
func (e *Engine) appendSupervisorFailureMessage(ctx context.Context, threadID string, lastAt time.Time, err error) {
	if e == nil || e.Store == nil || strings.TrimSpace(threadID) == "" {
		return
	}
	msg := domain.SupervisorMessage{
		ID:          uuid.NewString(),
		ThreadID:    threadID,
		Role:        domain.SupervisorRoleSystem,
		ContentJSON: agentFailureContentJSON(agentTurnFailureText(err)),
		CreatedAt:   afterMessages(e.now(), lastAt),
	}
	// Best-effort: the turn already failed; a storage error here must not mask it.
	_ = e.Store.AppendSupervisorMessage(ctx, msg)
}
