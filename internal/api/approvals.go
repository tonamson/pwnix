package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"rtresearch/internal/domain"
)

type approvalResponse struct {
	ID                 string                `json:"id"`
	RunID              string                `json:"run_id"`
	NodeID             string                `json:"node_id"`
	ToolInvocationID   string                `json:"tool_invocation_id"`
	Description        string                `json:"description"`
	Risk               string                `json:"risk"`
	ProposedActionJSON string                `json:"proposed_action_json"`
	InvocationHash     string                `json:"invocation_hash"`
	Status             domain.ApprovalStatus `json:"status"`
	Reason             string                `json:"reason"`
	RequestedAt        time.Time             `json:"requested_at"`
	ExpiresAt          time.Time             `json:"expires_at"`
	DecidedAt          time.Time             `json:"decided_at"`
}

func approvalResponseFrom(a domain.Approval) approvalResponse {
	return approvalResponse{
		ID: a.ID, RunID: a.RunID, NodeID: a.NodeID,
		ToolInvocationID: a.ToolInvocationID, Description: a.Description,
		Risk: a.Risk, ProposedActionJSON: a.ProposedActionJSON,
		InvocationHash: a.InvocationHash, Status: a.Status, Reason: a.Reason,
		RequestedAt: a.RequestedAt, ExpiresAt: a.ExpiresAt, DecidedAt: a.DecidedAt,
	}
}

func (s *Server) listApprovals(w http.ResponseWriter, r *http.Request) {
	raw := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("status")))
	if raw == "" {
		raw = string(domain.ApprovalPending)
	}
	status := domain.ApprovalStatus(raw)
	if !status.Valid() {
		writeError(w, http.StatusBadRequest, "bad_request", "status must be pending, approved, denied, or expired")
		return
	}
	now := s.deps.Now().UTC()
	if err := s.deps.Store.ExpireApprovals(r.Context(), now); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to expire approvals")
		return
	}
	approvals, err := s.deps.Store.ListApprovalsByStatus(r.Context(), status)
	if err != nil {
		writeStoreErr(w, err, "approval not found")
		return
	}
	out := make([]approvalResponse, 0, len(approvals))
	for _, a := range approvals {
		out = append(out, approvalResponseFrom(a))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

type approvalDecisionRequest struct {
	Reason string `json:"reason"`
}

func (s *Server) approveApproval(w http.ResponseWriter, r *http.Request) {
	s.decideApproval(w, r, domain.ApprovalApproved)
}

func (s *Server) denyApproval(w http.ResponseWriter, r *http.Request) {
	s.decideApproval(w, r, domain.ApprovalDenied)
}

func (s *Server) decideApproval(w http.ResponseWriter, r *http.Request, target domain.ApprovalStatus) {
	id := chi.URLParam(r, "id")
	var req approvalDecisionRequest
	// The decision body is optional; an empty body means no reason.
	if err := decodeJSON(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	now := s.deps.Now().UTC()
	if err := s.deps.Store.ExpireApprovals(r.Context(), now); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to expire approvals")
		return
	}
	a, err := s.deps.Store.GetApproval(r.Context(), id)
	if err != nil {
		writeStoreErr(w, err, "approval not found")
		return
	}
	if a.Status != domain.ApprovalPending {
		if a.Status == domain.ApprovalExpired {
			writeError(w, http.StatusConflict, "conflict", "approval has expired")
			return
		}
		writeError(w, http.StatusConflict, "conflict", fmt.Sprintf("approval is already %s", a.Status))
		return
	}
	if !a.ExpiresAt.IsZero() && !a.ExpiresAt.After(now) {
		writeError(w, http.StatusConflict, "conflict", "approval has expired")
		return
	}
	if err := s.deps.Store.DecideApproval(r.Context(), id, target, strings.TrimSpace(req.Reason), now); err != nil {
		writeStoreErr(w, err, "approval not found")
		return
	}
	updated, err := s.deps.Store.GetApproval(r.Context(), id)
	if err != nil {
		writeStoreErr(w, err, "approval not found")
		return
	}
	// Audit the operator decision on the hash-chained event timeline. Both the
	// audit append and the run resume below are best-effort: the decision is
	// already durable and must still be returned to the caller.
	s.recordApprovalDecisionEvent(r, *updated, now)
	if updated.RunID != "" && s.deps.Engine != nil {
		_ = s.deps.Engine.ResumeRun(r.Context(), updated.RunID)
	}
	writeJSON(w, http.StatusOK, approvalResponseFrom(*updated))
}

func (s *Server) recordApprovalDecisionEvent(r *http.Request, a domain.Approval, decidedAt time.Time) {
	var runID *string
	if a.RunID != "" {
		id := a.RunID
		runID = &id
	}
	payload, err := json.Marshal(map[string]any{
		"approval_id":        a.ID,
		"run_id":             a.RunID,
		"node_id":            a.NodeID,
		"tool_invocation_id": a.ToolInvocationID,
		"status":             string(a.Status),
		"reason":             a.Reason,
	})
	if err != nil {
		return
	}
	_, _ = s.deps.Store.AppendEvent(r.Context(), domain.Event{
		RunID:       runID,
		Ts:          decidedAt,
		Kind:        "approval_decided",
		ActorType:   domain.EventActorOperator,
		ActorID:     "",
		NodeID:      a.NodeID,
		PayloadJSON: string(payload),
	})
}
