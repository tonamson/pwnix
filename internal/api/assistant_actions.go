package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/playbooks"
	"pwnix/internal/policy"
	"pwnix/internal/store"
)

// Assistant action confirmation is the only path that executes a proposed
// action. The model writes assistant_actions rows; an authenticated operator
// confirms a card and this file revalidates and executes it through the same
// shared helpers and engine methods as the UI routes.

const (
	assistantActionStatusEvent    = "assistant_action"
	assistantActionSucceededEvent = "assistant_action_succeeded"
	assistantActionFailedEvent    = "assistant_action_failed"
	assistantActionRejectedEvent  = "assistant_action_rejected"
)

var assistantActionPayloadHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

type assistantActionConfirmRequest struct {
	ThreadID    string `json:"thread_id"`
	PayloadHash string `json:"payload_hash"`
}

type assistantActionRejectRequest struct {
	ThreadID string `json:"thread_id"`
	Reason   string `json:"reason,omitempty"`
}

type assistantActionConfirmResponse struct {
	Action assistantActionResponse `json:"action"`
	Result map[string]any          `json:"result"`
}

// assistantActionNeedsEngine reports whether confirming the action requires the
// run controller. Engagement/scope/policy edits and the advisory cleanup
// acknowledgement stay usable on a store-only deployment.
func assistantActionNeedsEngine(actionType string) bool {
	switch actionType {
	case domain.AssistantActionRunStart, domain.AssistantActionPlaybookRun,
		domain.AssistantActionReportRequest, domain.AssistantActionRunControl:
		return true
	}
	return false
}

func assistantActionCrossThread(w http.ResponseWriter) {
	writeError(w, http.StatusConflict, "action_cross_thread", "action belongs to another conversation")
}

func assistantActionBadHash(w http.ResponseWriter) {
	writeError(w, http.StatusBadRequest, "bad_request", "payload_hash must be 64 lowercase hex")
}

func assistantActionInvalidPayload() (map[string]any, string, string) {
	return nil, "invalid_argument", "action payload is invalid"
}

func assistantActionResultFromJSON(raw string) map[string]any {
	result := map[string]any{}
	if trimmed := strings.TrimSpace(raw); trimmed != "" && json.Valid([]byte(trimmed)) {
		_ = json.Unmarshal([]byte(trimmed), &result)
	}
	if result == nil {
		result = map[string]any{}
	}
	return result
}

func assistantActionResultIDs(result map[string]any) map[string]string {
	ids := make(map[string]string)
	for key, value := range result {
		if !strings.HasSuffix(key, "_id") {
			continue
		}
		if text, ok := value.(string); ok && strings.TrimSpace(text) != "" {
			ids[key] = text
		}
	}
	return ids
}

func assistantSafeUIPath(prefix, id string) string {
	id = strings.TrimSpace(id)
	if id == "" || strings.ContainsAny(id, "/\\?#") {
		return ""
	}
	return prefix + id
}

func (s *Server) confirmAssistantAction(w http.ResponseWriter, r *http.Request) {
	var req assistantActionConfirmRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	threadID := strings.TrimSpace(req.ThreadID)
	payloadHash := strings.TrimSpace(req.PayloadHash)
	if threadID == "" || payloadHash == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "thread_id and payload_hash are required")
		return
	}
	if !assistantActionPayloadHashPattern.MatchString(payloadHash) {
		assistantActionBadHash(w)
		return
	}

	id := chi.URLParam(r, "id")
	action, err := s.deps.Store.GetAssistantAction(r.Context(), id)
	if err != nil {
		writeStoreErr(w, err, "assistant action not found")
		return
	}
	if strings.TrimSpace(action.ThreadID) != threadID {
		assistantActionCrossThread(w)
		return
	}
	now := s.deps.Now().UTC()
	if err := s.deps.Store.ExpireAssistantActions(r.Context(), action.ThreadID, now); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	current, err := s.deps.Store.GetAssistantAction(r.Context(), id)
	if err != nil {
		writeStoreErr(w, err, "assistant action not found")
		return
	}
	if current.Status == domain.AssistantActionPending && assistantActionNeedsEngine(current.ActionType) && s.deps.Engine == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "engine is not configured")
		return
	}
	if current.Status == domain.AssistantActionPending && current.ActionType == domain.AssistantActionPlaybookRun && !s.playbooksAvailable() {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "playbook service is not configured")
		return
	}
	// Action outcomes are chat reward facts; sync after the handler finishes
	// (best-effort, never affects the response).
	defer s.syncChatRewards(r.Context(), action.ThreadID)
	claimed, err := s.deps.Store.ClaimAssistantAction(r.Context(), id, payloadHash, now)
	if err != nil {
		s.writeAssistantActionClaimErr(w, r.Context(), id, err)
		return
	}
	if claimed.Status == domain.AssistantActionSucceeded {
		// Idempotent replay: the durable result is returned, never re-executed.
		writeJSON(w, http.StatusOK, assistantActionConfirmResponse{
			Action: assistantActionResponseFrom(*claimed),
			Result: assistantActionResultFromJSON(claimed.ResultJSON),
		})
		return
	}
	// The durable claim committed above. Finish the action even if the client
	// disconnects mid-execution so the card cannot stay executing forever.
	execCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 60*time.Second)
	defer cancel()
	s.recordAssistantActionStatus(execCtx, *claimed, domain.AssistantActionExecuting)

	if err := assistantActionSummaryComplete(claimed.SummaryJSON); err != nil {
		s.finishAssistantActionFailure(w, execCtx, claimed, "invalid_argument", "action summary is incomplete")
		return
	}
	result, code, message := s.executeAssistantAction(execCtx, *claimed)
	if code != "" {
		s.finishAssistantActionFailure(w, execCtx, claimed, code, message)
		return
	}
	finished, err := s.finishAssistantActionSuccess(execCtx, claimed, result)
	if err != nil {
		s.writeAssistantActionFinishErr(w, execCtx, claimed.ID, err)
		return
	}
	// Continue the conversation automatically: the operator confirmed the card,
	// so the assistant runs a follow-up turn (report the outcome, propose next
	// steps) instead of stalling until the operator types again. Best-effort and
	// idempotent (keyed on the action id); a failure never fails the confirm.
	s.enqueueAssistantContinuation(execCtx, *finished, result)
	writeJSON(w, http.StatusOK, assistantActionConfirmResponse{
		Action: assistantActionResponseFrom(*finished),
		Result: assistantActionResultFromJSON(finished.ResultJSON),
	})
}

// enqueueAssistantContinuation kicks off the automatic follow-up assistant turn
// after a confirmed action. The note is model-facing (not shown to the
// operator) and carries only the action type and the safe id-shaped result
// values, never payload content.
func (s *Server) enqueueAssistantContinuation(ctx context.Context, action domain.AssistantAction, result map[string]any) {
	if s.deps.Engine == nil {
		return
	}
	var note strings.Builder
	note.WriteString("The operator just confirmed and executed the action card \"")
	note.WriteString(action.ActionType)
	note.WriteString("\".")
	if ids := assistantActionResultIDs(result); len(ids) > 0 {
		keys := make([]string, 0, len(ids))
		for key := range ids {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		note.WriteString(" Result:")
		for _, key := range keys {
			note.WriteString(" ")
			note.WriteString(key)
			note.WriteString("=")
			note.WriteString(ids[key])
			note.WriteString(";")
		}
	}
	note.WriteString(" Continue the task now without waiting for another operator message: use your read tools to check the resulting state, tell the operator in their language what happened, and propose the next step or action card if one is needed.")
	_, _ = s.deps.Engine.EnqueueAssistantContinuation(ctx, action.ThreadID, action.ID, note.String())
}

func (s *Server) rejectAssistantAction(w http.ResponseWriter, r *http.Request) {
	var req assistantActionRejectRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	threadID := strings.TrimSpace(req.ThreadID)
	if threadID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "thread_id is required")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if !utf8.ValidString(reason) || utf8.RuneCountInString(reason) > 300 {
		writeError(w, http.StatusBadRequest, "bad_request", "reason must be valid UTF-8 and at most 300 characters")
		return
	}

	id := chi.URLParam(r, "id")
	action, err := s.deps.Store.GetAssistantAction(r.Context(), id)
	if err != nil {
		writeStoreErr(w, err, "assistant action not found")
		return
	}
	if strings.TrimSpace(action.ThreadID) != threadID {
		assistantActionCrossThread(w)
		return
	}

	now := s.deps.Now().UTC()
	if err := s.deps.Store.ExpireAssistantActions(r.Context(), action.ThreadID, now); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if err := s.deps.Store.RejectAssistantAction(r.Context(), id, reason, now); err != nil {
		s.writeAssistantActionRejectErr(w, r.Context(), id, err)
		return
	}
	rejected, err := s.deps.Store.GetAssistantAction(r.Context(), id)
	if err != nil {
		rejected = action
		rejected.Status = domain.AssistantActionRejected
		rejected.ErrorCode = "rejected"
		rejected.ErrorMessage = reason
		rejected.UpdatedAt = now
		rejected.ExecutedAt = now
	}
	s.recordAssistantActionStatus(r.Context(), *rejected, domain.AssistantActionRejected)
	s.syncChatRewards(r.Context(), rejected.ThreadID)
	s.recordOperatorAuditEventContext(r.Context(), assistantActionRejectedEvent, map[string]any{
		"thread_id":     rejected.ThreadID,
		"action_id":     rejected.ID,
		"action_type":   rejected.ActionType,
		"reason_length": utf8.RuneCountInString(reason),
	}, now)
	writeJSON(w, http.StatusOK, assistantActionResponseFrom(*rejected))
}

func assistantActionSummaryComplete(raw string) error {
	var summary domain.AssistantActionSummary
	if err := json.Unmarshal([]byte(raw), &summary); err != nil {
		return err
	}
	return summary.Validate()
}

func (s *Server) writeAssistantActionClaimErr(w http.ResponseWriter, ctx context.Context, id string, cause error) {
	switch {
	case errors.Is(cause, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "assistant action not found")
	case errors.Is(cause, store.ErrAssistantActionExpired):
		writeError(w, http.StatusConflict, "action_expired", "action expired; propose it again")
	case errors.Is(cause, store.ErrAssistantActionStale):
		writeError(w, http.StatusConflict, "action_stale", "action payload changed; refresh and review the latest action")
	case errors.Is(cause, store.ErrAssistantActionNotPending), errors.Is(cause, store.ErrConflict):
		s.writeAssistantActionStatusConflict(w, ctx, id)
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

func (s *Server) writeAssistantActionRejectErr(w http.ResponseWriter, ctx context.Context, id string, cause error) {
	switch {
	case errors.Is(cause, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "assistant action not found")
	case errors.Is(cause, store.ErrAssistantActionNotPending):
		s.writeAssistantActionStatusConflict(w, ctx, id)
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

func (s *Server) writeAssistantActionFinishErr(w http.ResponseWriter, ctx context.Context, id string, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusConflict, "action_not_pending", "action is no longer available")
	case errors.Is(err, store.ErrConflict):
		current, getErr := s.deps.Store.GetAssistantAction(ctx, id)
		if errors.Is(getErr, store.ErrNotFound) {
			writeError(w, http.StatusConflict, "action_not_pending", "action is no longer available")
			return
		}
		if getErr != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		if current.Status == domain.AssistantActionExecuting {
			writeError(w, http.StatusConflict, "action_in_progress", "action is already executing")
			return
		}
		writeError(w, http.StatusConflict, "action_not_pending", "action is no longer pending")
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

func (s *Server) writeAssistantActionStatusConflict(w http.ResponseWriter, ctx context.Context, id string) {
	current, err := s.deps.Store.GetAssistantAction(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "assistant action not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	switch current.Status {
	case domain.AssistantActionExpired:
		writeError(w, http.StatusConflict, "action_expired", "action expired; propose it again")
	case domain.AssistantActionSuperseded:
		writeError(w, http.StatusConflict, "action_superseded", "action was superseded by a newer proposal")
	case domain.AssistantActionExecuting:
		writeError(w, http.StatusConflict, "action_in_progress", "action is already executing")
	default:
		writeError(w, http.StatusConflict, "action_not_pending", "action is no longer pending")
	}
}

func (s *Server) finishAssistantActionFailure(w http.ResponseWriter, ctx context.Context, action *domain.AssistantAction, code, message string) {
	now := s.deps.Now().UTC()
	if err := s.deps.Store.FinishAssistantAction(ctx, action.ID, domain.AssistantActionFailed, "{}", code, message, now); err != nil {
		s.writeAssistantActionFinishErr(w, ctx, action.ID, err)
		return
	}
	failed := *action
	failed.Status = domain.AssistantActionFailed
	failed.ResultJSON = "{}"
	failed.ErrorCode = code
	failed.ErrorMessage = message
	failed.UpdatedAt = now
	failed.ExecutedAt = now
	s.recordAssistantActionStatus(ctx, failed, domain.AssistantActionFailed)
	s.recordOperatorAuditEventContext(ctx, assistantActionFailedEvent, map[string]any{
		"thread_id":   failed.ThreadID,
		"action_id":   failed.ID,
		"action_type": failed.ActionType,
		"error_code":  code,
	}, now)
	writeError(w, http.StatusConflict, "action_failed", "action could not be executed")
}

func (s *Server) finishAssistantActionSuccess(ctx context.Context, action *domain.AssistantAction, result map[string]any) (*domain.AssistantAction, error) {
	if result == nil {
		result = map[string]any{}
	}
	resultJSON, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	now := s.deps.Now().UTC()
	if err := s.deps.Store.FinishAssistantAction(ctx, action.ID, domain.AssistantActionSucceeded, string(resultJSON), "", "", now); err != nil {
		return nil, err
	}
	finished := *action
	finished.Status = domain.AssistantActionSucceeded
	finished.ResultJSON = string(resultJSON)
	finished.ErrorCode = ""
	finished.ErrorMessage = ""
	finished.UpdatedAt = now
	finished.ExecutedAt = now
	s.recordAssistantActionStatus(ctx, finished, domain.AssistantActionSucceeded)
	s.recordOperatorAuditEventContext(ctx, assistantActionSucceededEvent, map[string]any{
		"thread_id":   finished.ThreadID,
		"action_id":   finished.ID,
		"action_type": finished.ActionType,
		"result_ids":  assistantActionResultIDs(result),
	}, now)
	return &finished, nil
}

func (s *Server) recordAssistantActionStatus(ctx context.Context, action domain.AssistantAction, status string) {
	s.recordOperatorAuditEventContext(ctx, assistantActionStatusEvent, map[string]any{
		"thread_id":   action.ThreadID,
		"action_id":   action.ID,
		"action_type": action.ActionType,
		"status":      status,
	}, s.deps.Now().UTC())
}

// executeAssistantAction decodes the stored canonical payload strictly and
// executes it through the shared UI helpers/RunController. It returns a safe
// IDs-only result on success or a sanitized code/message on failure.
func (s *Server) executeAssistantAction(ctx context.Context, action domain.AssistantAction) (map[string]any, string, string) {
	raw := []byte(action.PayloadJSON)
	switch action.ActionType {
	case domain.AssistantActionEngagementCreate:
		var payload domain.AssistantEngagementCreatePayload
		if err := domain.DecodeAssistantActionPayload(raw, &payload); err != nil {
			return assistantActionInvalidPayload()
		}
		engagement, err := s.createEngagementRecord(ctx, engagementRequest{
			Name:             payload.Name,
			Client:           payload.Client,
			ContractRef:      payload.ContractRef,
			AuthorizedBy:     payload.AuthorizedBy,
			ValidFrom:        payload.ValidFrom,
			ValidTo:          payload.ValidTo,
			Notes:            payload.Notes,
			Profile:          payload.Profile,
			Environment:      payload.Environment,
			TraceCaptureMode: payload.TraceCaptureMode,
			TestType:         payload.TestType,
			SourceRef:        payload.SourceRef,
		}, action.ID)
		if err != nil {
			return assistantActionExecutionError(err)
		}
		// Bind this assistant thread to the engagement it just created so the
		// engagement's Supervisor Chat can surface the originating conversation.
		// Best-effort: the engagement already committed, so a bind failure only
		// leaves Supervisor Chat without the link, it never fails the create.
		_ = s.deps.Store.SetAssistantThreadEngagement(ctx, action.ThreadID, engagement.ID)
		return map[string]any{
			"engagement_id": engagement.ID,
			"ui_path":       assistantSafeUIPath("/engagements?id=", engagement.ID),
		}, "", ""

	case domain.AssistantActionEngagementUpdate:
		var payload domain.AssistantEngagementUpdatePayload
		if err := domain.DecodeAssistantActionPayload(raw, &payload); err != nil {
			return assistantActionInvalidPayload()
		}
		if !assistantEngagementUpdateHasChanges(payload) {
			return nil, "invalid_argument", "update has no changed fields"
		}
		engagement, err := s.updateEngagementRecordPartial(ctx, strings.TrimSpace(payload.EngagementID), engagementUpdatePatch{
			Name:             payload.Name,
			Client:           payload.Client,
			ContractRef:      payload.ContractRef,
			AuthorizedBy:     payload.AuthorizedBy,
			ValidFrom:        payload.ValidFrom,
			ValidTo:          payload.ValidTo,
			Notes:            payload.Notes,
			Profile:          payload.Profile,
			Environment:      payload.Environment,
			TraceCaptureMode: payload.TraceCaptureMode,
		}, action.ID)
		if err != nil {
			return assistantActionExecutionError(err)
		}
		return map[string]any{
			"engagement_id": engagement.ID,
			"ui_path":       assistantSafeUIPath("/engagements?id=", engagement.ID),
		}, "", ""

	case domain.AssistantActionEngagementActivate, domain.AssistantActionEngagementArchive:
		var payload domain.AssistantEngagementStatusPayload
		if err := domain.DecodeAssistantActionPayload(raw, &payload); err != nil {
			return assistantActionInvalidPayload()
		}
		var engagement *domain.Engagement
		var err error
		if action.ActionType == domain.AssistantActionEngagementActivate {
			engagement, err = s.activateEngagementRecord(ctx, strings.TrimSpace(payload.EngagementID))
		} else {
			engagement, err = s.archiveEngagementRecord(ctx, strings.TrimSpace(payload.EngagementID))
		}
		if err != nil {
			return assistantActionExecutionError(err)
		}
		return map[string]any{
			"engagement_id": engagement.ID,
			"ui_path":       assistantSafeUIPath("/engagements?id=", engagement.ID),
		}, "", ""

	case domain.AssistantActionScopeAdd:
		var payload domain.AssistantScopeAddPayload
		if err := domain.DecodeAssistantActionPayload(raw, &payload); err != nil {
			return assistantActionInvalidPayload()
		}
		engagementID := strings.TrimSpace(payload.EngagementID)
		rule, err := s.addScopeRuleRecord(ctx, engagementID, scopeRuleRequest{
			Type:  domain.ScopeRuleType(payload.Type),
			Value: payload.Value,
			Ports: payload.Ports,
			Note:  payload.Note,
		})
		if err != nil {
			return assistantActionExecutionError(err)
		}
		return map[string]any{
			"engagement_id": engagementID,
			"rule_id":       rule.ID,
			"ui_path":       assistantSafeUIPath("/engagements?id=", engagementID),
		}, "", ""

	case domain.AssistantActionScopeDelete:
		var payload domain.AssistantScopeDeletePayload
		if err := domain.DecodeAssistantActionPayload(raw, &payload); err != nil {
			return assistantActionInvalidPayload()
		}
		engagementID := strings.TrimSpace(payload.EngagementID)
		ruleID := strings.TrimSpace(payload.RuleID)
		if err := s.deleteScopeRuleRecord(ctx, engagementID, ruleID); err != nil {
			return assistantActionExecutionError(err)
		}
		return map[string]any{
			"engagement_id": engagementID,
			"rule_id":       ruleID,
			"ui_path":       assistantSafeUIPath("/engagements?id=", engagementID),
		}, "", ""

	case domain.AssistantActionPolicyUpdate:
		var payload domain.AssistantPolicyUpdatePayload
		if err := domain.DecodeAssistantActionPayload(raw, &payload); err != nil {
			return assistantActionInvalidPayload()
		}
		engagementID := strings.TrimSpace(payload.EngagementID)
		updated, err := s.applyAssistantPolicyUpdate(ctx, engagementID, payload)
		if err != nil {
			return assistantActionExecutionError(err)
		}
		return map[string]any{
			"engagement_id": updated.EngagementID,
			"ui_path":       assistantSafeUIPath("/engagements?id=", updated.EngagementID),
		}, "", ""

	case domain.AssistantActionRunStart:
		var payload domain.AssistantRunStartPayload
		if err := domain.DecodeAssistantActionPayload(raw, &payload); err != nil {
			return assistantActionInvalidPayload()
		}
		engagementID := strings.TrimSpace(payload.EngagementID)
		goal := strings.TrimSpace(payload.Goal)
		if engagementID == "" || goal == "" {
			return nil, "invalid_argument", "engagement_id and goal are required"
		}
		routing, err := normalizeModelRouting(payload.ModelRouting)
		if err != nil {
			return nil, "invalid_argument", "model_routing must be a JSON object"
		}
		if s.deps.Engine == nil {
			return nil, "unavailable", "engine is not configured"
		}
		run, err := s.deps.Engine.StartRun(ctx, engagementID, goal, domain.OriginSupervisor, routing)
		if err != nil {
			return assistantActionExecutionError(err)
		}
		if run == nil {
			return nil, "internal_error", "run could not be started"
		}
		resultEngagementID := strings.TrimSpace(run.EngagementID)
		if resultEngagementID == "" {
			resultEngagementID = engagementID
		}
		return map[string]any{
			"run_id":        run.ID,
			"engagement_id": resultEngagementID,
			"ui_path":       assistantSafeUIPath("/runs?id=", run.ID),
		}, "", ""

	case domain.AssistantActionPlaybookRun:
		var payload domain.AssistantPlaybookRunPayload
		if err := domain.DecodeAssistantActionPayload(raw, &payload); err != nil {
			return assistantActionInvalidPayload()
		}
		engagementID := strings.TrimSpace(payload.EngagementID)
		playbookName := strings.TrimSpace(payload.Playbook)
		if engagementID == "" || playbookName == "" {
			return nil, "invalid_argument", "engagement_id and playbook are required"
		}
		params := payload.Params
		if params == nil {
			params = map[string]string{}
		}
		if err := playbooks.ValidateRunParams(params); err != nil {
			return nil, "invalid_playbook_params", "playbook parameters are invalid"
		}
		paramsJSON, err := json.Marshal(params)
		if err != nil {
			return nil, "invalid_playbook_params", "playbook parameters are invalid"
		}
		if s.deps.Engine == nil {
			return nil, "unavailable", "engine is not configured"
		}
		if !s.playbooksAvailable() {
			return nil, "unavailable", "playbook service is not configured"
		}
		run, playbookRun, err := s.deps.Engine.StartPlaybookRun(ctx, engagementID, playbookName,
			strings.TrimSpace(payload.Version), string(paramsJSON), domain.OriginSupervisor)
		if err != nil {
			return assistantActionExecutionError(err)
		}
		if run == nil || playbookRun == nil {
			return nil, "internal_error", "playbook run could not be started"
		}
		resultEngagementID := strings.TrimSpace(run.EngagementID)
		if resultEngagementID == "" {
			resultEngagementID = engagementID
		}
		return map[string]any{
			"run_id":          run.ID,
			"playbook_run_id": playbookRun.ID,
			"engagement_id":   resultEngagementID,
			"ui_path":         assistantSafeUIPath("/playbooks?run=", playbookRun.ID),
		}, "", ""

	case domain.AssistantActionReportRequest:
		var payload domain.AssistantReportRequestPayload
		if err := domain.DecodeAssistantActionPayload(raw, &payload); err != nil {
			return assistantActionInvalidPayload()
		}
		runID := strings.TrimSpace(payload.RunID)
		if runID == "" {
			return nil, "invalid_argument", "run_id is required"
		}
		if _, err := s.deps.Store.GetRun(ctx, runID); err != nil {
			return assistantActionExecutionError(err)
		}
		if s.deps.Engine == nil {
			return nil, "unavailable", "engine is not configured"
		}
		jobID, err := s.deps.Engine.EnqueueReport(ctx, runID)
		if err != nil {
			return assistantActionExecutionError(err)
		}
		return map[string]any{
			"run_id":  runID,
			"job_id":  jobID,
			"ui_path": assistantSafeUIPath("/runs?id=", runID),
		}, "", ""

	case domain.AssistantActionRunControl:
		var payload domain.AssistantRunControlPayload
		if err := domain.DecodeAssistantActionPayload(raw, &payload); err != nil {
			return assistantActionInvalidPayload()
		}
		runID := strings.TrimSpace(payload.RunID)
		control := strings.ToLower(strings.TrimSpace(payload.Action))
		if runID == "" {
			return nil, "invalid_argument", "run_id is required"
		}
		if s.deps.Engine == nil {
			return nil, "unavailable", "engine is not configured"
		}
		var err error
		switch control {
		case "pause":
			err = s.deps.Engine.PauseRun(ctx, runID)
		case "resume":
			err = s.deps.Engine.ResumeRun(ctx, runID)
		case "stop":
			err = s.deps.Engine.StopRun(ctx, runID)
		default:
			return nil, "invalid_argument", "action must be pause, resume, or stop"
		}
		if err != nil {
			return assistantActionExecutionError(err)
		}
		run, err := s.deps.Store.GetRun(ctx, runID)
		if err != nil {
			return assistantActionExecutionError(err)
		}
		return map[string]any{
			"run_id":  run.ID,
			"status":  string(run.Status),
			"ui_path": assistantSafeUIPath("/runs?id=", run.ID),
		}, "", ""

	case domain.AssistantActionCleanupPropose:
		var payload domain.AssistantCleanupProposePayload
		if err := domain.DecodeAssistantActionPayload(raw, &payload); err != nil {
			return assistantActionInvalidPayload()
		}
		engagementID := strings.TrimSpace(payload.EngagementID)
		runID := strings.TrimSpace(payload.RunID)
		if engagementID == "" || runID == "" {
			return nil, "invalid_argument", "engagement_id and run_id are required"
		}
		engagement, err := s.deps.Store.GetEngagement(ctx, engagementID)
		if err != nil {
			return assistantActionExecutionError(err)
		}
		run, err := s.deps.Store.GetRun(ctx, runID)
		if err != nil {
			return assistantActionExecutionError(err)
		}
		if run.EngagementID != engagement.ID {
			return nil, "invalid_argument", "run does not belong to the engagement"
		}
		return map[string]any{
			"acknowledged":  true,
			"run_id":        run.ID,
			"engagement_id": engagement.ID,
			"ui_path":       assistantSafeUIPath("/runs?id=", run.ID),
		}, "", ""
	}
	return nil, "invalid_argument", "unsupported action type"
}

func assistantEngagementUpdateHasChanges(payload domain.AssistantEngagementUpdatePayload) bool {
	return payload.Name != nil || payload.Client != nil || payload.ContractRef != nil ||
		payload.AuthorizedBy != nil || payload.ValidFrom != nil || payload.ValidTo != nil ||
		payload.Notes != nil || payload.Profile != nil || payload.Environment != nil ||
		payload.TraceCaptureMode != nil
}

func assistantActionExecutionError(err error) (map[string]any, string, string) {
	var apiErr *httpStatusError
	if errors.As(err, &apiErr) {
		switch apiErr.code {
		case "not_found":
			return nil, "not_found", "target not found"
		case "internal_error":
			return nil, "internal_error", "internal server error"
		default:
			return nil, "invalid_argument", "action validation failed"
		}
	}
	switch {
	case errors.Is(err, engine.ErrEngagementNotAuthorized):
		return nil, "engagement_not_authorized", "engagement is not active or authorization is invalid"
	case errors.Is(err, engine.ErrPlaybookEnvironmentMismatch):
		return nil, "playbook_environment_mismatch", "playbook environment does not match the engagement"
	case errors.Is(err, playbooks.ErrPlaybookNotFound):
		return nil, "playbook_not_found", "playbook not found"
	case errors.Is(err, playbooks.ErrPlaybookDisabled):
		return nil, "playbook_disabled", "playbook is disabled"
	case errors.Is(err, playbooks.ErrInvalidRunParams):
		return nil, "invalid_playbook_params", "playbook parameters are invalid"
	case errors.Is(err, policy.ErrCapExceeded):
		return nil, "cap_reached", "policy cap reached"
	case errors.Is(err, store.ErrNotFound):
		return nil, "not_found", "target not found"
	case errors.Is(err, store.ErrConflict):
		return nil, "conflict", "target changed or conflicts with an existing resource"
	default:
		return nil, "internal_error", "internal server error"
	}
}

func (s *Server) applyAssistantPolicyUpdate(ctx context.Context, engagementID string, payload domain.AssistantPolicyUpdatePayload) (*domain.EngagementPolicy, error) {
	if _, err := s.deps.Store.GetEngagement(ctx, engagementID); err != nil {
		return nil, err
	}
	existing, err := s.deps.Store.GetEngagementPolicy(ctx, engagementID)
	if errors.Is(err, store.ErrNotFound) {
		def := defaultPolicy(engagementID)
		existing = &def
	} else if err != nil {
		return nil, err
	}
	req := policyRequest{
		ApprovalMode:              existing.ApprovalMode,
		PassiveSourcesEnabled:     append([]string(nil), existing.PassiveSourcesEnabled...),
		AllowedPacksTools:         append([]string(nil), existing.AllowedPacksTools...),
		MaxRatePerMin:             existing.MaxRatePerMin,
		AutoWebResearch:           existing.AutoWebResearch,
		AutoApproveLowRisk:        existing.AutoApproveLowRisk,
		AutoApproveHTTPFetch:      existing.AutoApproveHTTPFetch,
		CVEWatchEnabled:           existing.CVEWatchEnabled,
		DefaultBudgetTokens:       existing.DefaultBudgetTokens,
		L3GatewayEnabled:          existing.L3GatewayEnabled,
		L3MaxPacketsPerSecond:     existing.L3MaxPacketsPerSecond,
		L3MaxPacketBurst:          existing.L3MaxPacketBurst,
		L3MaxConnectionsPerMinute: existing.L3MaxConnectionsPerMinute,
		L3MaxConnectionBurst:      existing.L3MaxConnectionBurst,
		L3MaxConcurrent:           existing.L3MaxConcurrent,
		L3DNSQueriesPerMinute:     existing.L3DNSQueriesPerMinute,
		L3DNSBurst:                existing.L3DNSBurst,
		CloudEnabled:              existing.CloudEnabled,
		Phase3Enabled:             existing.Phase3Enabled,
		LabProfiles:               append([]string(nil), existing.LabProfiles...),
	}
	if req.ApprovalMode == "" {
		req.ApprovalMode = domain.ApprovalModeRiskBased
	}
	if payload.ApprovalMode != nil {
		req.ApprovalMode = *payload.ApprovalMode
	}
	if payload.PassiveSourcesEnabled != nil {
		req.PassiveSourcesEnabled = *payload.PassiveSourcesEnabled
	}
	if payload.AllowedPacksTools != nil {
		req.AllowedPacksTools = *payload.AllowedPacksTools
	}
	if payload.MaxRatePerMin != nil {
		req.MaxRatePerMin = *payload.MaxRatePerMin
	}
	if payload.AutoWebResearch != nil {
		req.AutoWebResearch = *payload.AutoWebResearch
	}
	if payload.AutoApproveLowRisk != nil {
		req.AutoApproveLowRisk = *payload.AutoApproveLowRisk
	}
	if payload.AutoApproveHTTPFetch != nil {
		req.AutoApproveHTTPFetch = *payload.AutoApproveHTTPFetch
	}
	if payload.CVEWatchEnabled != nil {
		req.CVEWatchEnabled = *payload.CVEWatchEnabled
	}
	if payload.DefaultBudgetTokens != nil {
		req.DefaultBudgetTokens = *payload.DefaultBudgetTokens
	}
	if payload.L3GatewayEnabled != nil {
		req.L3GatewayEnabled = *payload.L3GatewayEnabled
	}
	if payload.L3MaxPacketsPerSecond != nil {
		req.L3MaxPacketsPerSecond = *payload.L3MaxPacketsPerSecond
	}
	if payload.L3MaxPacketBurst != nil {
		req.L3MaxPacketBurst = *payload.L3MaxPacketBurst
	}
	if payload.L3MaxConnectionsPerMinute != nil {
		req.L3MaxConnectionsPerMinute = *payload.L3MaxConnectionsPerMinute
	}
	if payload.L3MaxConnectionBurst != nil {
		req.L3MaxConnectionBurst = *payload.L3MaxConnectionBurst
	}
	if payload.L3MaxConcurrent != nil {
		req.L3MaxConcurrent = *payload.L3MaxConcurrent
	}
	if payload.L3DNSQueriesPerMinute != nil {
		req.L3DNSQueriesPerMinute = *payload.L3DNSQueriesPerMinute
	}
	if payload.L3DNSBurst != nil {
		req.L3DNSBurst = *payload.L3DNSBurst
	}
	if payload.CloudEnabled != nil {
		req.CloudEnabled = *payload.CloudEnabled
	}
	if payload.Phase3Enabled != nil {
		req.Phase3Enabled = *payload.Phase3Enabled
	}
	if payload.LabProfiles != nil {
		req.LabProfiles = *payload.LabProfiles
	}
	if payload.PerRoleBudgetTokens != nil {
		req.PerRoleBudgetTokens = payload.PerRoleBudgetTokens
	}
	if payload.CampaignRulesJSON != nil {
		req.CampaignRulesJSON = payload.CampaignRulesJSON
	}
	if payload.CapsJSON != nil {
		req.CapsJSON = payload.CapsJSON
	}
	if payload.StepUpClassesJSON != nil {
		req.StepUpClassesJSON = payload.StepUpClassesJSON
	}
	if payload.AllowedCapabilitiesJSON != nil {
		req.AllowedCapabilitiesJSON = payload.AllowedCapabilitiesJSON
	}
	return s.applyPolicyUpdateFromCurrent(ctx, engagementID, req, existing)
}
