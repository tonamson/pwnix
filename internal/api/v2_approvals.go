package api

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
)

type approvalCreateRequest struct {
	ApprovalKind       domain.ApprovalKind `json:"approval_kind"`
	EngagementID       string              `json:"engagement_id"`
	RunID              string              `json:"run_id"`
	NodeID             string              `json:"node_id"`
	ToolInvocationID   string              `json:"tool_invocation_id"`
	SessionID          string              `json:"session_id"`
	SessionActionID    string              `json:"session_action_id"`
	PlanNodeIDsJSON    json.RawMessage     `json:"plan_node_ids_json"`
	PlanNodeIDs        json.RawMessage     `json:"plan_node_ids"`
	Plan               json.RawMessage     `json:"plan"`
	BlastRadiusJSON    json.RawMessage     `json:"blast_radius_json"`
	CleanupPlanJSON    json.RawMessage     `json:"cleanup_plan_json"`
	Description        string              `json:"description"`
	Risk               string              `json:"risk"`
	ProposedActionJSON json.RawMessage     `json:"proposed_action_json"`
	Payload            json.RawMessage     `json:"payload"`
	ValidatedArgs      json.RawMessage     `json:"validated_args"`
	RequestedAt        string              `json:"requested_at"`
	ExpiresAt          string              `json:"expires_at"`
	// U4 shared-approval request fields (poc_replay / report_export).
	FindingID       string   `json:"finding_id"`
	POCID           string   `json:"poc_id"`
	PackageID       string   `json:"package_id"`
	Mode            string   `json:"mode"`
	Interpreter     string   `json:"interpreter"`
	Args            []string `json:"args"`
	TargetRef       string   `json:"target_ref"`
	TimeoutS        int      `json:"timeout_s"`
	ReportRunID     string   `json:"report_run_id"`
	Format          string   `json:"format"`
	Language        string   `json:"language"`
	IncludeEvidence *bool    `json:"include_evidence"`
	RedactPII       *bool    `json:"redact_pii"`
}

func rawJSONOrString(raw json.RawMessage, field string) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return "", fmt.Errorf("%s is invalid", field)
		}
		return strings.TrimSpace(s), nil
	}
	if len(trimmed) > maxPolicyV2JSONBytes {
		return "", fmt.Errorf("%s exceeds %d bytes", field, maxPolicyV2JSONBytes)
	}
	return string(trimmed), nil
}

func canonicalJSONString(raw []byte) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "{}", nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return "", err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			err = errors.New("unexpected trailing JSON content")
		}
		return "", err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return "", err
	}
	return strings.TrimSuffix(buf.String(), "\n"), nil
}

func normalizeJSONField(raw json.RawMessage, field, want string) (string, error) {
	s, err := rawJSONOrString(raw, field)
	if err != nil {
		return "", err
	}
	if s == "" {
		return "", nil
	}
	if _, err := canonicalJSONString([]byte(s)); err != nil {
		return "", fmt.Errorf("%s must be valid JSON: %w", field, err)
	}
	trimmed := strings.TrimSpace(s)
	if want == "array" && !strings.HasPrefix(trimmed, "[") {
		return "", fmt.Errorf("%s must be a JSON array", field)
	}
	if want == "object" && !strings.HasPrefix(trimmed, "{") {
		return "", fmt.Errorf("%s must be a JSON object", field)
	}
	canonical, err := canonicalJSONString([]byte(trimmed))
	if err != nil {
		return "", err
	}
	return canonical, nil
}

func (s *Server) requireApprovalsService(w http.ResponseWriter) bool {
	if s.deps.Approvals == nil || s.deps.Approvals.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "approval service is not configured")
		return false
	}
	return true
}

func (s *Server) createApproval(w http.ResponseWriter, r *http.Request) {
	if !s.requireApprovalsService(w) {
		return
	}
	svc := s.approvalsService()
	if svc == nil || svc.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "approval service is not configured")
		return
	}
	var req approvalCreateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	kind := req.ApprovalKind
	if kind == "" {
		kind = domain.ApprovalKindToolInvocation
	}
	if !kind.Valid() {
		writeError(w, http.StatusBadRequest, "unsupported_approval_kind", "unsupported approval_kind")
		return
	}
	if kind == domain.ApprovalKindPocReplay {
		s.createPOCReplayApproval(w, r, req)
		return
	}
	if kind == domain.ApprovalKindReportExport {
		s.createReportExportApproval(w, r, req)
		return
	}
	engagementID := strings.TrimSpace(req.EngagementID)
	if engagementID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "engagement_id is required")
		return
	}
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	plan, err := normalizeJSONField(req.PlanNodeIDsJSON, "plan_node_ids_json", "array")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if plan == "" {
		plan, err = normalizeJSONField(req.PlanNodeIDs, "plan_node_ids", "array")
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
	}
	if plan == "" {
		if p, perr := normalizeJSONField(req.Plan, "plan", "array"); perr == nil {
			plan = p
		}
	}
	if plan == "" {
		plan = "[]"
	}
	blast, err := normalizeJSONField(req.BlastRadiusJSON, "blast_radius_json", "object")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if blast == "" {
		blast = "{}"
	}
	cleanup, err := normalizeJSONField(req.CleanupPlanJSON, "cleanup_plan_json", "object")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if cleanup == "" {
		cleanup = "{}"
	}
	proposedRaw := req.ProposedActionJSON
	if len(bytes.TrimSpace(proposedRaw)) == 0 {
		proposedRaw = req.Payload
	}
	if len(bytes.TrimSpace(proposedRaw)) == 0 {
		proposedRaw = req.ValidatedArgs
	}
	proposed, err := normalizeJSONField(proposedRaw, "proposed_action_json", "")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if proposed == "" {
		proposed = "{}"
	}
	redactor := s.vaultRedactor().Clone()
	description := redactor.RedactString(strings.TrimSpace(req.Description))
	risk := strings.ToLower(strings.TrimSpace(req.Risk))
	redactJSON := func(raw string) string {
		if safe, rerr := redactJSONWith(raw, redactor); rerr == nil {
			return safe
		}
		return redactor.RedactString(raw)
	}
	proposed = redactJSON(proposed)
	plan = redactJSON(plan)
	blast = redactJSON(blast)
	cleanup = redactJSON(cleanup)

	var requestedAt, expiresAt time.Time
	if strings.TrimSpace(req.RequestedAt) != "" {
		t, perr := time.Parse(time.RFC3339, strings.TrimSpace(req.RequestedAt))
		if perr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "requested_at must be RFC3339")
			return
		}
		requestedAt = t.UTC()
	}
	if strings.TrimSpace(req.ExpiresAt) != "" {
		t, perr := time.Parse(time.RFC3339, strings.TrimSpace(req.ExpiresAt))
		if perr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "expires_at must be RFC3339")
			return
		}
		expiresAt = t.UTC()
	}
	refsJSON, _ := canonicalJSONString([]byte(v2JSONMarshalBytes(map[string]any{
		"run_id":             strings.TrimSpace(req.RunID),
		"node_id":            strings.TrimSpace(req.NodeID),
		"tool_invocation_id": strings.TrimSpace(req.ToolInvocationID),
		"session_id":         strings.TrimSpace(req.SessionID),
		"session_action_id":  strings.TrimSpace(req.SessionActionID),
		"plan_node_ids_json": plan,
		"blast_radius_json":  blast,
		"cleanup_plan_json":  cleanup,
		"description":        description,
	})))
	argsJSON := proposed
	fields := policy.ApprovalHashFields{
		Kind:                  string(kind),
		EngagementID:          engagementID,
		ActionClass:           string(kind),
		Risk:                  risk,
		EffectivePolicyJSON:   "{}",
		ValidatedArgsJSON:     argsJSON,
		L3PolicyJSON:          "{}",
		CredentialScopeJSON:   "{}",
		ServiceActionRefsJSON: refsJSON,
	}
	hash, err := policy.CanonicalApprovalHash(string(kind), fields)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	svcNow := svc
	if svcNow.Now == nil && s.deps.Now != nil {
		cp := *svcNow
		cp.Now = s.deps.Now
		svcNow = &cp
	}
	created, err := svcNow.Request(r.Context(), approval.RequestInput{
		EngagementID:       engagementID,
		ApprovalKind:       kind,
		RunID:              strings.TrimSpace(req.RunID),
		NodeID:             strings.TrimSpace(req.NodeID),
		ToolInvocationID:   strings.TrimSpace(req.ToolInvocationID),
		SessionID:          strings.TrimSpace(req.SessionID),
		SessionActionID:    strings.TrimSpace(req.SessionActionID),
		PlanNodeIDsJSON:    plan,
		BlastRadiusJSON:    blast,
		CleanupPlanJSON:    cleanup,
		Description:        description,
		Risk:               risk,
		ProposedActionJSON: proposed,
		InvocationHash:     hash,
		RequestedAt:        requestedAt,
		ExpiresAt:          expiresAt,
	})
	if err != nil {
		if errors.Is(err, store.ErrApprovalInvalid) || errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		writeStoreErr(w, err, "approval not found")
		return
	}
	writeJSON(w, http.StatusCreated, approvalResponseFrom(*created))
}

func v2JSONMarshalBytes(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte("{}")
	}
	return b
}

// requiredClassesForDecision returns the step-up classes surfaced to clients.
func requiredClassesForDecision(decision policy.DecisionV2, kind domain.ApprovalKind) []string {
	out := make([]string, 0, 2)
	if c := strings.TrimSpace(decision.Class); c != "" {
		out = append(out, c)
	}
	if k := string(kind); k != "" && (len(out) == 0 || out[0] != k) {
		out = append(out, k)
	}
	if len(out) == 0 {
		out = append(out, string(domain.ApprovalKindToolInvocation))
	}
	return out
}

// requestStepUpApproval reuses a matching pending approval or creates one via
// the shared approval.Service. It performs no side effect other than the
// approval row itself.
func (s *Server) requestStepUpApproval(ctx context.Context, engagementID, sessionID, sessionActionID string, kind domain.ApprovalKind, hash, risk, description, proposedJSON string, requiredClasses []string) (*domain.Approval, error) {
	if s.deps.Approvals == nil || s.deps.Approvals.Store == nil {
		return nil, errApprovalServiceUnavailable
	}
	svc := s.approvalsService()
	if svc == nil || svc.Store == nil {
		return nil, errApprovalServiceUnavailable
	}
	if pending, err := svc.List(ctx, domain.ApprovalPending, engagementID); err == nil {
		for i := range pending {
			a := pending[i]
			if a.ApprovalKind == kind && a.InvocationHash == hash &&
				a.SessionID == sessionID && a.SessionActionID == sessionActionID {
				cp := a
				return &cp, nil
			}
		}
	}
	return svc.Request(ctx, approval.RequestInput{
		EngagementID:       engagementID,
		ApprovalKind:       kind,
		SessionID:          sessionID,
		SessionActionID:    sessionActionID,
		Description:        description,
		Risk:               risk,
		ProposedActionJSON: proposedJSON,
		InvocationHash:     hash,
	})
}

func writeStepUpRequired(w http.ResponseWriter, a *domain.Approval, requiredClasses []string, reason string) {
	if len(requiredClasses) == 0 {
		requiredClasses = approvalRequiredClasses(*a)
	}
	writeJSON(w, http.StatusConflict, map[string]any{
		"error":            "step_up_required",
		"approval_id":      a.ID,
		"approval_hash":    a.InvocationHash,
		"approval_kind":    string(a.ApprovalKind),
		"required_classes": requiredClasses,
		"reason":           reason,
	})
}

// consumeStepUpApproval verifies the presented hash matches the canonical
// hash recomputed for this request and atomically consumes the approval once.
var errApprovalServiceUnavailable = errors.New("approval service is not configured")

func (s *Server) consumeStepUpApproval(w http.ResponseWriter, r *http.Request, approvalID, approvalHash, expectedHash, actorKind, ref string) bool {
	if !s.requireApprovalsService(w) {
		return false
	}
	approvalID = strings.TrimSpace(approvalID)
	approvalHash = strings.TrimSpace(approvalHash)
	if approvalID == "" || approvalHash == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "approval_id and approval_hash must be provided together")
		return false
	}
	if subtle.ConstantTimeCompare([]byte(approvalHash), []byte(expectedHash)) != 1 {
		writeError(w, http.StatusBadRequest, "approval_hash_mismatch", "approval hash does not match the requested action")
		return false
	}
	svc := s.approvalsService()
	if svc == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "approval service is not configured")
		return false
	}
	if _, err := svc.Consume(r.Context(), approvalID, approvalHash, actorKind, ref); err != nil {
		writeApprovalErr(w, err)
		return false
	}
	return true
}

func writeCapReached(w http.ResponseWriter, engagementID, metric string, limit, value int) {
	writeJSON(w, http.StatusConflict, map[string]any{
		"error":         "cap_reached",
		"metric":        metric,
		"limit":         limit,
		"value":         value,
		"engagement_id": engagementID,
		"run_id":        "",
	})
}
