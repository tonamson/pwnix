package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/policy"
	"pwnix/internal/services"
	"pwnix/internal/store"
)

type serviceProfileView struct {
	Name                 string   `json:"name"`
	Kind                 string   `json:"kind"`
	ImageRef             string   `json:"image_ref"`
	LabOnly              bool     `json:"lab_only"`
	RequiresLabDefault   bool     `json:"requires_lab_default"`
	RequiresCapabilities []string `json:"requires_capabilities"`
	StepUpClass          string   `json:"step_up_class"`
	AllowedActions       []string `json:"allowed_actions"`
	TTLMinutes           int      `json:"ttl_minutes"`
	LicenseNote          string   `json:"license_note"`
}

func (s *Server) serviceRegistry() *services.Registry {
	if s != nil && s.deps.Services != nil && s.deps.Services.Registry != nil {
		return s.deps.Services.Registry
	}
	return services.BuiltinRegistry()
}

func (s *Server) listServiceProfiles(w http.ResponseWriter, _ *http.Request) {
	profiles := s.serviceRegistry().List()
	out := make([]serviceProfileView, 0, len(profiles))
	for _, p := range profiles {
		caps := append([]string{}, p.RequiresCapabilities...)
		actions := append([]string{}, p.AllowedActions...)
		if caps == nil {
			caps = []string{}
		}
		if actions == nil {
			actions = []string{}
		}
		out = append(out, serviceProfileView{
			Name:                 p.Name,
			Kind:                 string(p.Kind),
			ImageRef:             p.ImageRef,
			LabOnly:              p.LabOnly,
			RequiresLabDefault:   p.RequiresLabDefault,
			RequiresCapabilities: caps,
			StepUpClass:          p.StepUpClass,
			AllowedActions:       actions,
			TTLMinutes:           p.TTLMinutes,
			LicenseNote:          p.LicenseNote,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func writeServiceStepUp(w http.ResponseWriter, step *services.StepUpRequiredError) {
	classes := append([]string{}, step.RequiredClasses...)
	if len(classes) == 0 && strings.TrimSpace(step.Class) != "" {
		classes = []string{step.Class}
	}
	writeJSON(w, http.StatusConflict, map[string]any{
		"error":            "step_up_required",
		"approval_id":      step.ApprovalID,
		"approval_hash":    step.ApprovalHash,
		"approval_kind":    string(domain.ApprovalKindServiceAction),
		"required_classes": classes,
		"reason":           step.Reason,
	})
}

// writeServiceError maps services.Manager sentinel/typed errors to HTTP
// envelopes without echoing secret material or raw storage errors. It returns
// true when it handled the error.
func (s *Server) writeServiceError(w http.ResponseWriter, engagementID string, err error) bool {
	if err == nil {
		return false
	}
	redactor := s.apiRedactor()
	safe := func(msg string) string { return redactor.RedactString(strings.TrimSpace(msg)) }
	var step *services.StepUpRequiredError
	if errors.As(err, &step) {
		step.Reason = safe(step.Reason)
		writeServiceStepUp(w, step)
		return true
	}
	var invalid *services.InvalidInputError
	if errors.As(err, &invalid) {
		writeError(w, http.StatusBadRequest, "bad_request", safe(invalid.Reason))
		return true
	}
	if errors.Is(err, services.ErrLabOnlyDenied) {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error":         "lab_only_denied",
			"lab_only":      true,
			"reason":        safe(err.Error()),
			"engagement_id": engagementID,
		})
		return true
	}
	var denied *services.DeniedError
	if errors.As(err, &denied) {
		reason := safe(denied.Reason)
		if strings.Contains(strings.ToLower(reason), "requires an explicit production campaign rule") {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error":                "lab_default_denied",
				"requires_lab_default": true,
				"reason":               reason,
				"engagement_id":        engagementID,
			})
			return true
		}
		writeError(w, http.StatusForbidden, "policy_denied", reason)
		return true
	}
	if errors.Is(err, approval.ErrApprovalConsumed) {
		writeError(w, http.StatusConflict, "approval_consumed", "approval already consumed")
		return true
	}
	if errors.Is(err, approval.ErrApprovalExpired) {
		writeError(w, http.StatusConflict, "conflict", "approval has expired")
		return true
	}
	if errors.Is(err, approval.ErrApprovalHashMismatch) {
		writeError(w, http.StatusForbidden, "approval_hash_mismatch", "approval hash does not match the requested action")
		return true
	}
	if errors.Is(err, approval.ErrApprovalInvalid) {
		writeError(w, http.StatusConflict, "conflict", "approval is invalid or not approved")
		return true
	}
	if errors.Is(err, policy.ErrCapExceeded) {
		capErr := &policy.CapExceededError{}
		metric := "sessions"
		limit, value := 0, 0
		if errors.As(err, &capErr) && capErr != nil {
			if capErr.Metric != "" {
				metric = capErr.Metric
			}
			limit, value = capErr.Limit, capErr.Value
		}
		writeCapReached(w, engagementID, metric, limit, value)
		return true
	}
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "not found")
		return true
	}
	if errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "conflict", safe(err.Error()))
		return true
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "not configured"):
		writeError(w, http.StatusServiceUnavailable, "unavailable", "service manager is not configured")
	case strings.Contains(msg, "cap tracker"), strings.Contains(msg, "cap check failed"):
		writeError(w, http.StatusInternalServerError, "cap_check_failed", "cap enforcement failed")
	default:
		if strings.Contains(msg, "engagement policy is required") {
			writeError(w, http.StatusForbidden, "policy_denied", "engagement policy is required")
			return true
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
	return true
}

// createServiceSession is the service_profile branch of POST /api/v1/sessions.
// It delegates to services.Manager.Create so LabOnly/RequiresLabDefault,
// capabilities, shared step-up approval and caps are enforced before any row
// or container exists.
func (s *Server) createServiceSession(w http.ResponseWriter, r *http.Request, req sessionCreateRequest) {
	if s.deps.Store == nil || s.deps.Services == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "service manager is not configured")
		return
	}
	if !s.requireEngine(w) {
		return
	}
	profileName := strings.TrimSpace(req.ServiceProfile)
	if profileName == "" || profileName != req.ServiceProfile {
		writeError(w, http.StatusBadRequest, "bad_request", "service_profile is invalid")
		return
	}
	if strings.TrimSpace(req.Provider) != "" {
		writeError(w, http.StatusBadRequest, "bad_request", "provider is derived from service_profile and must not be provided")
		return
	}
	if raw := strings.TrimSpace(string(req.Metadata)); raw != "" && raw != "null" {
		writeError(w, http.StatusBadRequest, "bad_request", "metadata is managed by the service profile and must not be provided")
		return
	}
	if strings.TrimSpace(req.MetadataJSON) != "" {
		writeError(w, http.StatusBadRequest, "bad_request", "metadata_json is managed by the service profile and must not be provided")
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
	profile, ok := s.serviceRegistry().Get(profileName)
	if !ok {
		writeError(w, http.StatusBadRequest, "bad_request", "unknown service_profile")
		return
	}
	if req.Kind != "" && req.Kind != domain.SessionKind(profile.Kind) {
		writeError(w, http.StatusBadRequest, "bad_request", "kind does not match service_profile")
		return
	}
	if strings.TrimSpace(req.ImageRef) != "" && strings.TrimSpace(req.ImageRef) != profile.ImageRef {
		writeError(w, http.StatusBadRequest, "bad_request", "image_ref does not match service_profile")
		return
	}
	segmentID := strings.TrimSpace(req.SegmentID)
	if segmentID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "segment_id is required")
		return
	}
	seg, serr := s.deps.Store.GetSegment(r.Context(), segmentID)
	if serr != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "segment_id references an unknown segment")
		return
	}
	if seg.EngagementID != engagementID {
		writeError(w, http.StatusBadRequest, "bad_request", "segment_id belongs to another engagement")
		return
	}
	runID := strings.TrimSpace(req.RunID)
	nodeID := strings.TrimSpace(req.NodeID)
	if !s.validateEngagementRunRef(w, r, engagementID, runID) {
		return
	}
	if !s.validateEngagementNodeRef(w, r, engagementID, nodeID) {
		return
	}
	approvalID := strings.TrimSpace(req.ApprovalID)
	approvalHash := strings.TrimSpace(req.ApprovalHash)
	if (approvalID == "") != (approvalHash == "") {
		writeError(w, http.StatusBadRequest, "bad_request", "approval_id and approval_hash must be provided together")
		return
	}
	session, err := s.deps.Services.Create(r.Context(), services.CreateInput{
		EngagementID: engagementID,
		RunID:        runID,
		NodeID:       nodeID,
		Profile:      profileName,
		SegmentID:    segmentID,
		ApprovalID:   approvalID,
		ApprovalHash: approvalHash,
	})
	if err != nil {
		s.writeServiceError(w, engagementID, err)
		return
	}
	jobID, err := s.deps.Engine.EnqueueSessionOp(r.Context(), engine.SessionOpPayload{
		Op:           engine.SessionOpStart,
		SessionID:    session.ID,
		ApprovalID:   approvalID,
		ApprovalHash: approvalHash,
		CapsReserved: true,
	})
	if err != nil {
		_ = s.deps.Store.UpdateSessionStatus(r.Context(), session.ID, domain.SessionStatusFailed, "", "")
		writeError(w, http.StatusInternalServerError, "enqueue_failed", "failed to enqueue session start")
		return
	}
	if fresh, gerr := s.deps.Store.GetSession(r.Context(), session.ID); gerr == nil {
		session = fresh
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"session": session,
		"job_id":  jobID,
	})
}

var validServiceSessionOps = map[string]bool{
	"start": true, "health": true, "rotate": true, "stop": true,
	"exec": true, "file_upload": true, "file_download": true,
	"service_action": true, "listener": true, "route": true,
}

// createServiceSessionAction handles POST /api/v1/sessions/{id}/actions for
// services.Manager-managed sessions. Body fields are strict: op, action, input,
// credential_ref, approval_id, approval_hash. Legacy command/cmd/path fields
// are rejected for service sessions.
func (s *Server) createServiceSessionAction(w http.ResponseWriter, r *http.Request, session *domain.Session, req sessionActionRequest) {
	if s.deps.Services == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "service manager is not configured")
		return
	}
	if !s.requireEngine(w) {
		return
	}
	hasLegacy := len(req.Command) > 0 && strings.TrimSpace(string(req.Command)) != "" && string(req.Command) != "null"
	hasLegacyCmd := len(req.Cmd) > 0 && strings.TrimSpace(string(req.Cmd)) != "" && string(req.Cmd) != "null"
	if hasLegacy || hasLegacyCmd || req.Path != "" || req.ArtifactID != "" || req.Content != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "service session actions use op, action, input, credential_ref")
		return
	}
	op := req.Op
	if op == "" || op != strings.TrimSpace(op) || !validServiceSessionOps[op] {
		writeError(w, http.StatusBadRequest, "bad_request", "unknown session op")
		return
	}
	actionName := req.Action
	if actionName != strings.TrimSpace(actionName) {
		writeError(w, http.StatusBadRequest, "bad_request", "action is invalid")
		return
	}
	approvalID := strings.TrimSpace(req.ApprovalID)
	approvalHash := strings.TrimSpace(req.ApprovalHash)
	if (approvalID == "") != (approvalHash == "") {
		writeError(w, http.StatusBadRequest, "bad_request", "approval_id and approval_hash must be provided together")
		return
	}
	extra := map[string]any{}
	if raw := strings.TrimSpace(string(req.Input)); raw != "" && raw != "null" {
		if len(raw) > 64*1024 {
			writeError(w, http.StatusBadRequest, "bad_request", "input exceeds 64KiB")
			return
		}
		canonical, cerr := canonicalJSONString([]byte(raw))
		if cerr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "input must be a valid JSON object")
			return
		}
		if !strings.HasPrefix(canonical, "{") {
			writeError(w, http.StatusBadRequest, "bad_request", "input must be a JSON object")
			return
		}
		if uerr := json.Unmarshal([]byte(canonical), &extra); uerr != nil || extra == nil {
			writeError(w, http.StatusBadRequest, "bad_request", "input must be a JSON object")
			return
		}
	}
	credentialRef := strings.TrimSpace(req.CredentialRef)
	if credentialRef != "" {
		if len(credentialRef) > 128 || strings.ContainsAny(credentialRef, " \t\r\n\x00") {
			writeError(w, http.StatusBadRequest, "bad_request", "credential_ref is invalid")
			return
		}
		if existing, ok := extra["credential_ref"].(string); ok && strings.TrimSpace(existing) != "" {
			if existing != credentialRef {
				writeError(w, http.StatusBadRequest, "bad_request", "credential_ref mismatch between request and input")
				return
			}
		} else {
			extra["credential_ref"] = credentialRef
		}
	}
	inputBytes, merr := json.Marshal(extra)
	if merr != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "input must be a valid JSON object")
		return
	}
	safeInput := redactJSONRaw(string(inputBytes), s.apiRedactor())
	canonicalInput, cerr := canonicalJSONString([]byte(safeInput))
	if cerr != nil || !strings.HasPrefix(canonicalInput, "{") {
		writeError(w, http.StatusBadRequest, "bad_request", "input must be a valid JSON object")
		return
	}
	actionID := uuid.NewString()
	if err := s.deps.Services.AuthorizeOp(r.Context(), services.OpRequest{
		Op: op, SessionID: session.ID, ActionID: actionID,
		ApprovalID: approvalID, ApprovalHash: approvalHash,
		Action: actionName, InputJSON: canonicalInput, CredentialRef: credentialRef,
	}); err != nil {
		s.writeServiceError(w, session.EngagementID, err)
		return
	}
	if !s.preflightActionCap(w, r, session) {
		return
	}
	if approvalID != "" {
		svc := s.approvalsService()
		if svc == nil || svc.Store == nil {
			writeError(w, http.StatusServiceUnavailable, "unavailable", "approval service is not configured")
			return
		}
		if _, cerr := svc.Consume(r.Context(), approvalID, approvalHash, "operator", "session_action:"+actionID); cerr != nil {
			s.writeServiceError(w, session.EngagementID, cerr)
			return
		}
	}
	storedAction := op
	if op == "service_action" {
		storedAction = actionName
	}
	now := s.deps.Now().UTC()
	act := domain.SessionAction{
		ID:         actionID,
		SessionID:  session.ID,
		RunID:      session.RunID,
		NodeID:     session.NodeID,
		ApprovalID: approvalID,
		Action:     storedAction,
		InputJSON:  canonicalInput,
		Status:     domain.SessionActionPending,
		CreatedAt:  now,
	}
	if err := act.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", s.apiRedactor().RedactString(err.Error()))
		return
	}
	if err := s.deps.Store.CreateSessionAction(r.Context(), act); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "session action already exists")
			return
		}
		writeStoreErr(w, err, "session not found")
		return
	}
	opPayload := engine.SessionOpPayload{
		Op: op, SessionID: session.ID, ActionID: actionID,
		ApprovalID: approvalID, ApprovalHash: approvalHash,
	}
	if op == "service_action" || op == "listener" || op == "route" {
		if op == "service_action" {
			opPayload.Action = actionName
		}
		opPayload.CredentialRef = credentialRef
		// The worker reads the canonical redacted input from session_actions;
		// the queue payload never carries file content or secret material.
	}
	jobID, err := s.deps.Engine.EnqueueSessionOp(r.Context(), opPayload)
	if err != nil {
		_ = s.deps.Store.UpdateSessionAction(r.Context(), act.ID, domain.SessionActionFailed, "", "failed to enqueue session op")
		writeError(w, http.StatusInternalServerError, "enqueue_failed", "failed to enqueue session action")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"action":         act,
		"session_action": act,
		"action_id":      act.ID,
		"job_id":         jobID,
		"op":             op,
		"session_id":     session.ID,
	})
}

type sessionRotateRequest struct {
	ApprovalID   string `json:"approval_id"`
	ApprovalHash string `json:"approval_hash"`
}

func (s *Server) rotateSession(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	if s.deps.Services == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "service manager is not configured")
		return
	}
	sessionID := chi.URLParam(r, "id")
	session, err := s.deps.Store.GetSession(r.Context(), sessionID)
	if err != nil {
		writeStoreErr(w, err, "session not found")
		return
	}
	if !services.IsManagedSessionMetadata(session.MetadataJSON) {
		writeError(w, http.StatusBadRequest, "bad_request", "session is not a service session")
		return
	}
	var req sessionRotateRequest
	if derr := decodeJSON(w, r, &req); derr != nil && !errors.Is(derr, io.EOF) {
		writeError(w, http.StatusBadRequest, "bad_request", derr.Error())
		return
	}
	approvalID := strings.TrimSpace(req.ApprovalID)
	approvalHash := strings.TrimSpace(req.ApprovalHash)
	if (approvalID == "") != (approvalHash == "") {
		writeError(w, http.StatusBadRequest, "bad_request", "approval_id and approval_hash must be provided together")
		return
	}
	if err := s.deps.Services.RotateWithApproval(r.Context(), session.ID, approvalID, approvalHash); err != nil {
		s.writeServiceError(w, session.EngagementID, err)
		return
	}
	if fresh, gerr := s.deps.Store.GetSession(r.Context(), session.ID); gerr == nil {
		session = fresh
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"session":    session,
		"session_id": session.ID,
		"rotated":    true,
	})
}

// preflightActionCap fails closed before approval consumption/enqueue when the
// actions cap is already reached. The worker still atomically increments the
// counter before executing the action.
func (s *Server) preflightActionCap(w http.ResponseWriter, r *http.Request, session *domain.Session) bool {
	if s.deps.Caps == nil || s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "cap tracker is not configured")
		return false
	}
	caps, err := s.deps.Caps.EffectiveCaps(r.Context(), session.EngagementID)
	if err != nil {
		s.appendCapCounterError(r, session, "actions", "cap counter unavailable")
		writeError(w, http.StatusInternalServerError, "cap_check_failed", "cap enforcement failed")
		return false
	}
	count, err := s.deps.Store.GetCapCounter(r.Context(), session.EngagementID, session.RunID, domain.CapMetricActions)
	if err != nil {
		s.appendCapCounterError(r, session, "actions", "cap counter unavailable")
		writeError(w, http.StatusInternalServerError, "cap_check_failed", "cap enforcement failed")
		return false
	}
	if caps.MaxActions > 0 && count >= caps.MaxActions {
		attempt := count + 1
		payload, _ := json.Marshal(map[string]any{
			"engagement_id": session.EngagementID,
			"run_id":        session.RunID,
			"node_id":       session.NodeID,
			"metric":        domain.CapMetricActions,
			"limit":         caps.MaxActions,
			"value":         attempt,
		})
		_, _ = s.deps.Store.AppendEvent(r.Context(), domain.Event{
			Ts:          s.deps.Now().UTC(),
			Kind:        "cap_reached",
			ActorType:   domain.EventActorSystem,
			PayloadJSON: string(payload),
		})
		writeCapReached(w, session.EngagementID, domain.CapMetricActions, caps.MaxActions, attempt)
		return false
	}
	return true
}

func (s *Server) appendCapCounterError(r *http.Request, session *domain.Session, metric, message string) {
	if s.deps.Store == nil {
		return
	}
	payload, _ := json.Marshal(map[string]any{
		"engagement_id": session.EngagementID,
		"run_id":        session.RunID,
		"node_id":       session.NodeID,
		"metric":        metric,
		"error":         message,
	})
	_, _ = s.deps.Store.AppendEvent(r.Context(), domain.Event{
		Ts:          s.deps.Now().UTC(),
		Kind:        "cap_counter_error",
		ActorType:   domain.EventActorSystem,
		PayloadJSON: string(payload),
	})
}

func (s *Server) redactedSessionAction(a domain.SessionAction) domain.SessionAction {
	a.InputJSON = redactJSONRaw(a.InputJSON, s.apiRedactor())
	a.Error = s.apiRedactor().RedactString(a.Error)
	return a
}
