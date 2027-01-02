package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/poc"
	"pwnix/internal/report"
	"pwnix/internal/store"
)

type approvalResponse struct {
	ID                 string                `json:"id"`
	ApprovalID         string                `json:"approval_id"`
	ApprovalKind       domain.ApprovalKind   `json:"approval_kind"`
	EngagementID       string                `json:"engagement_id"`
	RunID              string                `json:"run_id"`
	NodeID             string                `json:"node_id"`
	ToolInvocationID   string                `json:"tool_invocation_id"`
	SessionID          string                `json:"session_id"`
	SessionActionID    string                `json:"session_action_id"`
	PlanNodeIDsJSON    string                `json:"plan_node_ids_json"`
	BlastRadiusJSON    string                `json:"blast_radius_json"`
	CleanupPlanJSON    string                `json:"cleanup_plan_json"`
	Description        string                `json:"description"`
	Risk               string                `json:"risk"`
	ProposedActionJSON string                `json:"proposed_action_json"`
	RequiredClasses    []string              `json:"required_classes"`
	InvocationHash     string                `json:"invocation_hash"`
	ApprovalHash       string                `json:"approval_hash"`
	Status             domain.ApprovalStatus `json:"status"`
	Reason             string                `json:"reason"`
	RequestedAt        time.Time             `json:"requested_at"`
	ExpiresAt          time.Time             `json:"expires_at"`
	DecidedAt          time.Time             `json:"decided_at"`
	ConsumedAt         time.Time             `json:"consumed_at"`
	ConsumedRef        string                `json:"consumed_ref"`
}

func approvalRequiredClasses(a domain.Approval) []string {
	kind := a.ApprovalKind
	if kind == "" {
		kind = domain.ApprovalKindToolInvocation
	}
	return []string{string(kind)}
}

func approvalResponseFrom(a domain.Approval) approvalResponse {
	kind := a.ApprovalKind
	if kind == "" {
		kind = domain.ApprovalKindToolInvocation
	}
	plan := a.PlanNodeIDsJSON
	if plan == "" {
		plan = "[]"
	}
	blast := a.BlastRadiusJSON
	if blast == "" {
		blast = "{}"
	}
	cleanup := a.CleanupPlanJSON
	if cleanup == "" {
		cleanup = "{}"
	}
	proposed := a.ProposedActionJSON
	if proposed == "" {
		proposed = "{}"
	}
	return approvalResponse{
		ID: a.ID, ApprovalID: a.ID, ApprovalKind: kind, EngagementID: a.EngagementID,
		RunID: a.RunID, NodeID: a.NodeID, ToolInvocationID: a.ToolInvocationID,
		SessionID: a.SessionID, SessionActionID: a.SessionActionID,
		PlanNodeIDsJSON: plan, BlastRadiusJSON: blast, CleanupPlanJSON: cleanup,
		Description: a.Description, Risk: a.Risk, ProposedActionJSON: proposed,
		RequiredClasses: approvalRequiredClasses(a),
		InvocationHash:  a.InvocationHash, ApprovalHash: a.InvocationHash,
		Status: a.Status, Reason: a.Reason, RequestedAt: a.RequestedAt,
		ExpiresAt: a.ExpiresAt, DecidedAt: a.DecidedAt,
		ConsumedAt: a.ConsumedAt, ConsumedRef: a.ConsumedRef,
	}
}

// approvalsService returns the configured shared approval service or a
// durable fallback backed by Store+Now for legacy tests/callers. A nil
// result means neither service nor store is configured.
func (s *Server) approvalsService() *approval.Service {
	if s == nil {
		return nil
	}
	if s.deps.Approvals != nil {
		cp := *s.deps.Approvals
		if cp.Now == nil && s.deps.Now != nil {
			cp.Now = s.deps.Now
		}
		return &cp
	}
	if s.deps.Store == nil {
		return nil
	}
	return &approval.Service{Store: s.deps.Store, Now: s.deps.Now}
}

func writeApprovalErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, approval.ErrApprovalConsumed):
		writeError(w, http.StatusConflict, "approval_consumed", "approval already consumed")
	case errors.Is(err, approval.ErrApprovalExpired):
		writeError(w, http.StatusConflict, "conflict", "approval has expired")
	case errors.Is(err, approval.ErrApprovalHashMismatch):
		writeError(w, http.StatusBadRequest, "approval_hash_mismatch", "approval hash mismatch")
	case errors.Is(err, approval.ErrApprovalInvalid):
		writeError(w, http.StatusConflict, "conflict", "approval is invalid or not approved")
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "approval not found")
	case errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict, "conflict", err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

func (s *Server) listApprovals(w http.ResponseWriter, r *http.Request) {
	var status domain.ApprovalStatus
	values, hasStatus := r.URL.Query()["status"]
	engagementID := strings.TrimSpace(r.URL.Query().Get("engagement_id"))
	if !hasStatus {
		if engagementID != "" {
			// V2 filtered lists span all statuses unless status is explicit;
			// the unfiltered legacy list keeps its pending default.
			status = ""
		} else {
			status = domain.ApprovalPending
		}
	} else {
		raw := ""
		if len(values) > 0 {
			raw = strings.ToLower(strings.TrimSpace(values[0]))
		}
		if raw == "" || raw == "all" {
			status = ""
		} else {
			status = domain.ApprovalStatus(raw)
			if !status.Valid() {
				writeError(w, http.StatusBadRequest, "bad_request", "status must be pending, approved, denied, expired, or all")
				return
			}
		}
	}
	svc := s.approvalsService()
	if svc == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "approval service is not configured")
		return
	}
	now := s.deps.Now().UTC()
	if svc.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "approval store is not configured")
		return
	}
	if err := svc.Store.ExpireApprovals(r.Context(), now); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to expire approvals")
		return
	}
	approvals, err := svc.List(r.Context(), status, engagementID)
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

type approvalClearRequest struct {
	Status       string `json:"status"`
	EngagementID string `json:"engagement_id"`
}

// clearApprovals hard-deletes decided approvals of one status (approved, denied
// or expired), optionally scoped to an engagement. Pending is refused so an
// in-flight gate is never silently dropped, and a missing status is rejected so
// a clear is never a wipe-all.
func (s *Server) clearApprovals(w http.ResponseWriter, r *http.Request) {
	var req approvalClearRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	raw := strings.ToLower(strings.TrimSpace(req.Status))
	status := domain.ApprovalStatus(raw)
	if raw == "" || !status.Valid() {
		writeError(w, http.StatusBadRequest, "bad_request", "status must be approved, denied, or expired")
		return
	}
	if status == domain.ApprovalPending {
		writeError(w, http.StatusBadRequest, "bad_request", "pending approvals cannot be cleared")
		return
	}
	svc := s.approvalsService()
	if svc == nil || svc.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "approval store is not configured")
		return
	}
	deleted, err := svc.Store.DeleteApprovalsByStatus(r.Context(), status, strings.TrimSpace(req.EngagementID))
	if err != nil {
		writeStoreErr(w, err, "failed to clear approvals")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": deleted})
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
	svc := s.approvalsService()
	if svc == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "approval service is not configured")
		return
	}
	updated, err := svc.Decide(r.Context(), id, target, req.Reason)
	if err != nil {
		writeApprovalErr(w, err)
		return
	}
	now := s.deps.Now().UTC()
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
		"approval_kind":      string(a.ApprovalKind),
		"engagement_id":      a.EngagementID,
		"run_id":             a.RunID,
		"node_id":            a.NodeID,
		"tool_invocation_id": a.ToolInvocationID,
		"session_id":         a.SessionID,
		"session_action_id":  a.SessionActionID,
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

func (s *Server) createPOCReplayApproval(w http.ResponseWriter, r *http.Request, req approvalCreateRequest) {
	if s.deps.POC == nil || s.deps.POC.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "poc service is not configured")
		return
	}
	engagementID := strings.TrimSpace(req.EngagementID)
	findingID := strings.TrimSpace(req.FindingID)
	pocID := strings.TrimSpace(req.POCID)
	runID := strings.TrimSpace(req.RunID)
	if findingID == "" && pocID != "" {
		p, err := s.deps.Store.GetPOC(r.Context(), pocID)
		if err != nil {
			writeStoreErr(w, err, "poc not found")
			return
		}
		findingID = p.FindingID
	}
	if engagementID == "" && findingID != "" {
		f, err := s.deps.Store.GetFinding(r.Context(), findingID)
		if err != nil {
			writeStoreErr(w, err, "finding not found")
			return
		}
		engagementID = f.EngagementID
	}
	if engagementID == "" && runID != "" {
		run, err := s.deps.Store.GetRun(r.Context(), runID)
		if err != nil {
			writeStoreErr(w, err, "run not found")
			return
		}
		engagementID = run.EngagementID
	}
	if engagementID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "engagement_id, finding_id, poc_id or run_id is required")
		return
	}
	timeout := time.Duration(req.TimeoutS) * time.Second
	appr, err := s.deps.POC.RequestReplayApproval(r.Context(), poc.ReplayApprovalRequest{
		EngagementID: engagementID, RunID: runID, NodeID: strings.TrimSpace(req.NodeID),
		FindingID: findingID, POCID: pocID, PackageID: strings.TrimSpace(req.PackageID),
		Mode: domain.POCRunMode(strings.TrimSpace(req.Mode)), Interpreter: strings.TrimSpace(req.Interpreter),
		Args: append([]string{}, req.Args...), TargetRef: strings.TrimSpace(req.TargetRef), Timeout: timeout,
	})
	if err != nil {
		writePOCServiceErr(w, err, "poc or package not found")
		return
	}
	writeJSON(w, http.StatusCreated, approvalResponseFrom(*appr))
}

func (s *Server) createReportExportApproval(w http.ResponseWriter, r *http.Request, req approvalCreateRequest) {
	if s.deps.Reports == nil || s.deps.Reports.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "report service is not configured")
		return
	}
	reportRunID := strings.TrimSpace(req.ReportRunID)
	if reportRunID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "report_run_id is required")
		return
	}
	format := strings.ToLower(strings.TrimSpace(req.Format))
	if format == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "format is required")
		return
	}
	includeEvidence := true
	if req.IncludeEvidence != nil {
		includeEvidence = *req.IncludeEvidence
	}
	redactPII := true
	if req.RedactPII != nil {
		redactPII = *req.RedactPII
	}
	appr, err := s.deps.Reports.RequestExportApproval(r.Context(), report.ExportApprovalRequest{
		ReportRunID: reportRunID, Format: format, Language: strings.TrimSpace(req.Language),
		IncludeEvidence: includeEvidence, RedactPII: redactPII, IncludePII: !redactPII,
	})
	if err != nil {
		writeReportServiceErr(w, err, "report not found")
		return
	}
	writeJSON(w, http.StatusCreated, approvalResponseFrom(*appr))
}
