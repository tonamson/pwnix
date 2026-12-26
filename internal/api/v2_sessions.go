package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/egresspolicy"
	"pwnix/internal/engine"
	"pwnix/internal/partner"
	"pwnix/internal/policy"
	"pwnix/internal/services"
	"pwnix/internal/store"
	"pwnix/internal/tor"
	"pwnix/internal/vault"
)

const (
	sessionAuditStepUp = "session_action"
)

func (s *Server) loadPolicyForAPI(ctx context.Context, engagementID string) (domain.EngagementPolicy, error) {
	p, err := s.deps.Store.GetEngagementPolicy(ctx, engagementID)
	if errors.Is(err, store.ErrNotFound) {
		return defaultPolicy(engagementID), nil
	}
	if err != nil {
		return domain.EngagementPolicy{}, err
	}
	return *p, nil
}

func (s *Server) apiRedactor() *vault.Redactor {
	if s.deps.Vault != nil && s.deps.Vault.Redactor != nil {
		return s.deps.Vault.Redactor.Clone()
	}
	return vault.NewRedactor()
}

func sessionApprovalError(w http.ResponseWriter, err error) {
	if errors.Is(err, errApprovalServiceUnavailable) {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "approval service is not configured")
		return
	}
	writeStoreErr(w, err, "approval not found")
}

func sessionApprovalHash(op, engagementID, sessionID, risk, argsJSON, imageRef, network string) (string, error) {
	argsCanonical, err := canonicalJSONString([]byte(argsJSON))
	if err != nil {
		argsCanonical = "{}"
	}
	fields := policy.ApprovalHashFields{
		Kind:                  string(domain.ApprovalKindSessionAction),
		EngagementID:          engagementID,
		ActionClass:           sessionAuditStepUp,
		Risk:                  risk,
		EffectivePolicyJSON:   "{}",
		ValidatedArgsJSON:     argsCanonical,
		NetworkMode:           network,
		L3PolicyJSON:          "{}",
		CredentialScopeJSON:   "{}",
		ServiceActionRefsJSON: "{}",
		Extra: map[string]any{
			"op":         op,
			"session_id": sessionID,
			"image_ref":  imageRef,
			"network":    network,
		},
	}
	return policy.CanonicalApprovalHash(string(domain.ApprovalKindSessionAction), fields)
}

func sessionPolicyDecision(eng domain.Engagement, pol domain.EngagementPolicy, tool, risk, segmentID string, now time.Time) policy.DecisionV2 {
	return policy.EvaluateV2(policy.ActionContext{
		Tool:        tool,
		ActionClass: sessionAuditStepUp,
		Risk:        risk,
		Engagement:  eng,
		Policy:      pol,
		SegmentID:   segmentID,
		Now:         now,
	})
}

func normalizeSessionMetadata(reqMetadata json.RawMessage, metadataJSON string) (string, error) {
	if strings.TrimSpace(metadataJSON) != "" && len(bytes.TrimSpace(reqMetadata)) > 0 && string(bytes.TrimSpace(reqMetadata)) != "null" {
		return "", errors.New("provide either metadata or metadata_json, not both")
	}
	raw := strings.TrimSpace(metadataJSON)
	if raw == "" {
		trimmed := bytes.TrimSpace(reqMetadata)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			raw = "{}"
		} else if trimmed[0] == '"' {
			var s string
			if err := json.Unmarshal(trimmed, &s); err != nil {
				return "", errors.New("metadata is invalid")
			}
			raw = strings.TrimSpace(s)
			if raw == "" {
				raw = "{}"
			}
		} else {
			raw = string(trimmed)
		}
	}
	if len(raw) > maxPolicyV2JSONBytes {
		return "", errors.New("metadata exceeds size limit")
	}
	return normalizeJSONField(json.RawMessage(raw), "metadata", "object")
}

// rejectGenericSessionServiceMetadata prevents the generic U1 session API
// from forging service-managed session metadata. Service sessions must be
// created through services.Manager (profile policy, step-up approval, caps).
func rejectGenericSessionServiceMetadata(metadataJSON string) error {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(metadataJSON), &obj); err != nil {
		return nil
	}
	for _, key := range []string{"service_profile", "service_managed", "service_approval_id", "service_approval_hash"} {
		if _, present := obj[key]; present {
			return errors.New("service sessions must be created through the service profile API; metadata " + key + " is reserved")
		}
	}
	return nil
}

// sanitizeSessionForAPI removes server-internal replica addressing fields from
// generic session metadata before API responses. Replica BaseURLInternal is
// stored server-side in target_bindings and must never leak through sessions.
func sanitizeSessionMetadataForAPI(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" {
		return raw
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil || obj == nil {
		return raw
	}
	changed := false
	for _, key := range []string{"base_url_internal", "internal_url", "replica_base_url_internal"} {
		if _, ok := obj[key]; ok {
			delete(obj, key)
			changed = true
		}
	}
	if !changed {
		return raw
	}
	encoded, err := json.Marshal(obj)
	if err != nil {
		return "{}"
	}
	return string(encoded)
}

func sanitizeSessionForAPI(sess domain.Session) domain.Session {
	sess.MetadataJSON = sanitizeSessionMetadataForAPI(sess.MetadataJSON)
	return sess
}

type sessionCreateRequest struct {
	EngagementID   string             `json:"engagement_id"`
	ServiceProfile string             `json:"service_profile"`
	Kind           domain.SessionKind `json:"kind"`
	ImageRef       string             `json:"image_ref"`
	SegmentID      string             `json:"segment_id"`
	Provider       string             `json:"provider"`
	Metadata       json.RawMessage    `json:"metadata"`
	MetadataJSON   string             `json:"metadata_json"`
	RunID          string             `json:"run_id"`
	NodeID         string             `json:"node_id"`
	ApprovalID     string             `json:"approval_id"`
	ApprovalHash   string             `json:"approval_hash"`
}

func (s *Server) createSession(w http.ResponseWriter, r *http.Request) {
	if !s.requireEngine(w) {
		return
	}
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	var req sessionCreateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if strings.TrimSpace(req.ServiceProfile) != "" {
		s.createServiceSession(w, r, req)
		return
	}
	engagementID := strings.TrimSpace(req.EngagementID)
	if engagementID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "engagement_id is required")
		return
	}
	eng, err := s.deps.Store.GetEngagement(r.Context(), engagementID)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	if !req.Kind.Valid() {
		writeError(w, http.StatusBadRequest, "bad_request", "unknown session kind")
		return
	}
	provider := domain.SessionProviderDind
	if strings.TrimSpace(req.Provider) != "" {
		parsed, perr := domain.ParseSessionProvider(strings.TrimSpace(req.Provider))
		if perr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", perr.Error())
			return
		}
		provider = parsed
	}
	metadata, err := normalizeSessionMetadata(req.Metadata, req.MetadataJSON)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if err := rejectGenericSessionServiceMetadata(metadata); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	segmentID := strings.TrimSpace(req.SegmentID)
	if segmentID != "" {
		seg, serr := s.deps.Store.GetSegment(r.Context(), segmentID)
		if serr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "segment_id references an unknown segment")
			return
		}
		if seg.EngagementID != engagementID {
			writeError(w, http.StatusBadRequest, "bad_request", "segment_id belongs to another engagement")
			return
		}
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
	now := s.deps.Now().UTC()
	session := domain.Session{
		ID:              uuid.NewString(),
		EngagementID:    engagementID,
		RunID:           runID,
		NodeID:          nodeID,
		Provider:        provider,
		Kind:            req.Kind,
		Status:          domain.SessionStatusCreating,
		NetworkID:       segmentID,
		SegmentID:       segmentID,
		ImageRef:        strings.TrimSpace(req.ImageRef),
		CleanupSpecJSON: "{}",
		MetadataJSON:    metadata,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := session.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	pol, err := s.loadPolicyForAPI(r.Context(), engagementID)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	risk := "medium"
	decision := sessionPolicyDecision(*eng, pol, "session_create", risk, segmentID, now)
	if decision.Decision == policy.DecisionDeny {
		writeError(w, http.StatusForbidden, "policy_denied", decision.Reason)
		return
	}
	argsMap := map[string]any{
		"engagement_id": engagementID,
		"run_id":        session.RunID,
		"node_id":       session.NodeID,
		"kind":          string(session.Kind),
		"image_ref":     session.ImageRef,
		"segment_id":    segmentID,
		"provider":      string(provider),
		"metadata":      metadata,
	}
	argsJSON, _ := canonicalJSONString(v2JSONMarshalBytes(argsMap))
	hash, err := sessionApprovalHash("start", engagementID, "", risk, argsJSON, session.ImageRef, segmentID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to compute approval hash")
		return
	}
	if decision.Decision == policy.DecisionStepUp {
		if approvalID == "" {
			proposal, _ := canonicalJSONString(v2JSONMarshalBytes(map[string]any{
				"op": "start", "engagement_id": engagementID, "kind": string(session.Kind),
				"provider": string(provider), "image_ref": session.ImageRef,
				"run_id": session.RunID, "node_id": session.NodeID,
				"segment_id": segmentID, "metadata": metadata,
			}))
			svc := s.approvalsService()
			if svc == nil {
				writeError(w, http.StatusServiceUnavailable, "unavailable", "approval service is not configured")
				return
			}
			pending, rerr := s.requestStepUpApproval(r.Context(), engagementID, "", "", domain.ApprovalKindSessionAction, hash, risk,
				"create session "+string(session.Kind)+" ("+string(provider)+")", proposal,
				requiredClassesForDecision(decision, domain.ApprovalKindSessionAction))
			if rerr != nil {
				sessionApprovalError(w, rerr)
				return
			}
			writeStepUpRequired(w, pending, requiredClassesForDecision(decision, domain.ApprovalKindSessionAction), decision.Reason)
			return
		}
		if !s.consumeStepUpApproval(w, r, approvalID, approvalHash, hash, "operator", "session:"+session.ID) {
			return
		}
	}
	if s.deps.SessionEgress != nil {
		_, egressErr := s.deps.SessionEgress.ApproveSessionEgress(r.Context(), egresspolicy.SessionRequest{
			EngagementID: engagementID, RunID: runID, SessionID: session.ID,
			Kind: string(session.Kind), SegmentID: segmentID, L3: segmentID != "",
		})
		if egressErr != nil {
			if errors.Is(egressErr, tor.ErrTorProfileRequired) {
				writeError(w, http.StatusConflict, "tor_profile_required", egressErr.Error())
				return
			}
			if errors.Is(egressErr, partner.ErrTorUnsupportedNetworkMode) {
				writeError(w, http.StatusConflict, "tor_unsupported_network_mode", egressErr.Error())
				return
			}
			writeError(w, http.StatusForbidden, "egress_denied", egressErr.Error())
			return
		}
	}
	if !s.enforceCap(w, r, engagementID, domain.CapMetricSessions) {
		return
	}
	if session.Kind == domain.SessionKindVM {
		if !s.enforceCap(w, r, engagementID, domain.CapMetricVMs) {
			return
		}
	}
	if err := s.deps.Store.CreateSession(r.Context(), session); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "session already exists")
			return
		}
		writeStoreErr(w, err, "engagement not found")
		return
	}
	op := engine.SessionOpPayload{
		Op:           engine.SessionOpStart,
		SessionID:    session.ID,
		ApprovalID:   approvalID,
		ApprovalHash: approvalHash,
		CapsReserved: true,
	}
	jobID, err := s.deps.Engine.EnqueueSessionOp(r.Context(), op)
	if err != nil {
		_ = s.deps.Store.UpdateSessionStatus(r.Context(), session.ID, domain.SessionStatusFailed, "", "")
		writeError(w, http.StatusInternalServerError, "enqueue_failed", "failed to enqueue session start")
		return
	}
	if fresh, gerr := s.deps.Store.GetSession(r.Context(), session.ID); gerr == nil {
		session = *fresh
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"session": sanitizeSessionForAPI(session),
		"job_id":  jobID,
	})
}

func (s *Server) listSessions(w http.ResponseWriter, r *http.Request) {
	engagementID := strings.TrimSpace(r.URL.Query().Get("engagement_id"))
	if engagementID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "engagement_id is required")
		return
	}
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	sessions, err := s.deps.Store.ListSessionsByEngagement(r.Context(), engagementID)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	sanitized := make([]domain.Session, 0, len(sessions))
	for _, sess := range sessions {
		sanitized = append(sanitized, sanitizeSessionForAPI(sess))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": sanitized})
}

type sessionStopRequest struct {
	ApprovalID   string `json:"approval_id"`
	ApprovalHash string `json:"approval_hash"`
}

func (s *Server) stopSession(w http.ResponseWriter, r *http.Request) {
	if !s.requireEngine(w) {
		return
	}
	id := chi.URLParam(r, "id")
	session, err := s.deps.Store.GetSession(r.Context(), id)
	if err != nil {
		writeStoreErr(w, err, "session not found")
		return
	}
	if services.IsManagedSessionMetadata(session.MetadataJSON) && session.Status == domain.SessionStatusCleaned {
		writeJSON(w, http.StatusOK, map[string]any{
			"session":    sanitizeSessionForAPI(*session),
			"session_id": session.ID,
			"job_id":     "",
			"idempotent": true,
		})
		return
	}
	var req sessionStopRequest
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
	eng, err := s.deps.Store.GetEngagement(r.Context(), session.EngagementID)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	pol, err := s.loadPolicyForAPI(r.Context(), session.EngagementID)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	now := s.deps.Now().UTC()
	risk := "low"
	decision := sessionPolicyDecision(*eng, pol, "session_stop", risk, session.SegmentID, now)
	if decision.Decision == policy.DecisionDeny {
		writeError(w, http.StatusForbidden, "policy_denied", decision.Reason)
		return
	}
	argsJSON, _ := canonicalJSONString([]byte("{}"))
	hash, err := sessionApprovalHash("stop", session.EngagementID, session.ID, risk, argsJSON, session.ImageRef, session.SegmentID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to compute approval hash")
		return
	}
	if decision.Decision == policy.DecisionStepUp {
		if approvalID == "" {
			proposal, _ := canonicalJSONString(v2JSONMarshalBytes(map[string]any{"op": "stop", "session_id": session.ID}))
			pending, rerr := s.requestStepUpApproval(r.Context(), session.EngagementID, session.ID, "", domain.ApprovalKindSessionAction, hash, risk,
				"stop session "+session.ID, proposal, requiredClassesForDecision(decision, domain.ApprovalKindSessionAction))
			if rerr != nil {
				sessionApprovalError(w, rerr)
				return
			}
			writeStepUpRequired(w, pending, requiredClassesForDecision(decision, domain.ApprovalKindSessionAction), decision.Reason)
			return
		}
		if !s.consumeStepUpApproval(w, r, approvalID, approvalHash, hash, "operator", "session_stop:"+session.ID) {
			return
		}
	}
	jobID, err := s.deps.Engine.EnqueueSessionOp(r.Context(), engine.SessionOpPayload{
		Op:           engine.SessionOpStop,
		SessionID:    session.ID,
		ApprovalID:   approvalID,
		ApprovalHash: approvalHash,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "enqueue_failed", "failed to enqueue session stop")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"session":    sanitizeSessionForAPI(*session),
		"session_id": session.ID,
		"job_id":     jobID,
	})
}

type sessionActionRequest struct {
	Op            string          `json:"op"`
	Action        string          `json:"action"`
	Input         json.RawMessage `json:"input"`
	CredentialRef string          `json:"credential_ref"`
	Command       json.RawMessage `json:"command"`
	Cmd           json.RawMessage `json:"cmd"`
	Path          string          `json:"path"`
	ArtifactID    string          `json:"artifact_id"`
	Content       *string         `json:"content"`
	ApprovalID    string          `json:"approval_id"`
	ApprovalHash  string          `json:"approval_hash"`
}

func validateRelativeActionPath(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("path is required")
	}
	if strings.TrimSpace(raw) != raw || len(raw) > 512 {
		return "", errors.New("path is invalid")
	}
	if strings.ContainsRune(raw, '\x00') || strings.ContainsRune(raw, '\\') || strings.HasPrefix(raw, "/") {
		return "", errors.New("path must be a clean relative path")
	}
	clean := pathClean(raw)
	if clean != raw || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
		return "", errors.New("path contains traversal or unsafe segments")
	}
	for _, seg := range strings.Split(clean, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", errors.New("path contains unsafe segments")
		}
	}
	return clean, nil
}

func pathClean(p string) string {
	parts := strings.Split(p, "/")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		switch part {
		case "", ".":
			continue
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		default:
			out = append(out, part)
		}
	}
	return strings.Join(out, "/")
}

func parseActionCommand(raw json.RawMessage) ([]string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, errors.New("command is required for exec")
	}
	if trimmed[0] == '[' {
		var cmd []string
		if err := json.Unmarshal(trimmed, &cmd); err != nil {
			return nil, errors.New("command must be a string array or command string")
		}
		if len(cmd) == 0 {
			return nil, errors.New("command must not be empty")
		}
		for _, arg := range cmd {
			if strings.ContainsRune(arg, '\x00') {
				return nil, errors.New("command contains NUL")
			}
		}
		if cmd[0] == "" {
			return nil, errors.New("command executable is required")
		}
		return cmd, nil
	}
	var single string
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return nil, errors.New("command must be a string array or command string")
	}
	single = strings.TrimSpace(single)
	if single == "" {
		return nil, errors.New("command must not be empty")
	}
	if strings.ContainsRune(single, '\x00') {
		return nil, errors.New("command contains NUL")
	}
	return []string{"/bin/sh", "-c", single}, nil
}

func sessionActionRisk(action string) string {
	switch action {
	case engine.SessionOpHealth, engine.SessionOpStop:
		return "low"
	case engine.SessionOpRotate:
		return "high"
	default:
		return "medium"
	}
}

func (s *Server) createSessionAction(w http.ResponseWriter, r *http.Request) {
	if !s.requireEngine(w) {
		return
	}
	sessionID := chi.URLParam(r, "id")
	session, err := s.deps.Store.GetSession(r.Context(), sessionID)
	if err != nil {
		writeStoreErr(w, err, "session not found")
		return
	}
	if session.Status == domain.SessionStatusCleaned {
		writeError(w, http.StatusConflict, "conflict", "session is cleaned")
		return
	}
	var req sessionActionRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if services.IsManagedSessionMetadata(session.MetadataJSON) {
		s.createServiceSessionAction(w, r, session, req)
		return
	}
	if strings.TrimSpace(req.Op) != "" || strings.TrimSpace(req.CredentialRef) != "" ||
		(len(bytes.TrimSpace(req.Input)) > 0 && string(bytes.TrimSpace(req.Input)) != "null") {
		writeError(w, http.StatusBadRequest, "bad_request", "op, input and credential_ref require a service session")
		return
	}
	action := strings.TrimSpace(req.Action)
	if !engine.IsBaseSessionOp(action) || action != req.Action {
		writeError(w, http.StatusBadRequest, "bad_request", "unknown session action")
		return
	}
	if action == engine.SessionOpStart && session.Status != domain.SessionStatusCreating {
		writeError(w, http.StatusConflict, "conflict", "session is "+string(session.Status)+" and cannot be started")
		return
	}
	approvalID := strings.TrimSpace(req.ApprovalID)
	approvalHash := strings.TrimSpace(req.ApprovalHash)
	if (approvalID == "") != (approvalHash == "") {
		writeError(w, http.StatusBadRequest, "bad_request", "approval_id and approval_hash must be provided together")
		return
	}
	redactor := s.apiRedactor()
	var inputJSON string
	var argsMap map[string]any
	var deferredUploadPath, deferredUploadContent string
	hasDeferredUpload := false
	hasCommand := len(bytes.TrimSpace(req.Command)) > 0 && string(bytes.TrimSpace(req.Command)) != "null"
	hasCmd := len(bytes.TrimSpace(req.Cmd)) > 0 && string(bytes.TrimSpace(req.Cmd)) != "null"
	switch action {
	case engine.SessionOpExec:
		if req.Path != "" || req.ArtifactID != "" || req.Content != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "exec accepts only command")
			return
		}
		raw := req.Command
		if !hasCommand && hasCmd {
			raw = req.Cmd
		} else if hasCommand && hasCmd {
			writeError(w, http.StatusBadRequest, "bad_request", "provide either command or cmd, not both")
			return
		}
		cmd, cerr := parseActionCommand(raw)
		if cerr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", cerr.Error())
			return
		}
		redacted := make([]string, len(cmd))
		for i, arg := range cmd {
			redacted[i] = redactor.RedactString(arg)
		}
		b, _ := json.Marshal(map[string]any{"cmd": redacted})
		inputJSON = string(b)
		argsMap = map[string]any{"cmd": redacted}
	case engine.SessionOpFileUpload:
		if hasCommand || hasCmd {
			writeError(w, http.StatusBadRequest, "bad_request", "file_upload does not accept command")
			return
		}
		rel, perr := validateRelativeActionPath(strings.TrimSpace(req.Path))
		if perr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", perr.Error())
			return
		}
		artifactID := strings.TrimSpace(req.ArtifactID)
		hasArtifact := artifactID != ""
		hasContent := req.Content != nil
		if hasArtifact == hasContent {
			writeError(w, http.StatusBadRequest, "bad_request", "file_upload requires exactly one of artifact_id or content")
			return
		}
		if hasContent && len(*req.Content) > 1<<20 {
			writeError(w, http.StatusBadRequest, "bad_request", "content exceeds 1 MiB")
			return
		}
		if hasArtifact {
			b, _ := json.Marshal(map[string]any{"path": rel, "artifact_id": artifactID})
			inputJSON = string(b)
			argsMap = map[string]any{"path": rel, "artifact_id": artifactID}
		} else {
			redactedContent := redactor.RedactString(*req.Content)
			argsMap = map[string]any{"path": rel, "content_sha256": sha256Hex(*req.Content)}
			if len(redactedContent) > 60*1024 {
				// Stage only after policy allow / approval consume so 403/409
				// responses never leave orphan artifact rows or files behind.
				// The approval hash binds content_sha256 (stable across retries)
				// rather than the staged artifact ID generated later.
				hasDeferredUpload = true
				deferredUploadPath = rel
				deferredUploadContent = redactedContent
				inputJSON = "{}"
			} else {
				b, _ := json.Marshal(map[string]any{"path": rel, "content": redactedContent})
				inputJSON = string(b)
			}
		}
	case engine.SessionOpFileDownload:
		if hasCommand || hasCmd || req.ArtifactID != "" || req.Content != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "file_download accepts only path")
			return
		}
		rel, perr := validateRelativeActionPath(strings.TrimSpace(req.Path))
		if perr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", perr.Error())
			return
		}
		b, _ := json.Marshal(map[string]any{"path": rel})
		inputJSON = string(b)
		argsMap = map[string]any{"path": rel}
	default:
		if hasCommand || hasCmd || req.Path != "" || req.ArtifactID != "" || req.Content != nil {
			writeError(w, http.StatusBadRequest, "bad_request", action+" does not accept command/path/artifact_id/content")
			return
		}
		inputJSON = "{}"
		argsMap = map[string]any{}
	}
	now := s.deps.Now().UTC()
	act := domain.SessionAction{
		ID:         uuid.NewString(),
		SessionID:  session.ID,
		RunID:      session.RunID,
		NodeID:     session.NodeID,
		ApprovalID: approvalID,
		Action:     action,
		InputJSON:  inputJSON,
		Status:     domain.SessionActionPending,
		CreatedAt:  now,
	}
	if err := act.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	eng, err := s.deps.Store.GetEngagement(r.Context(), session.EngagementID)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	pol, err := s.loadPolicyForAPI(r.Context(), session.EngagementID)
	if err != nil {
		writeStoreErr(w, err, "engagement not found")
		return
	}
	risk := sessionActionRisk(action)
	decision := sessionPolicyDecision(*eng, pol, "session_"+action, risk, session.SegmentID, now)
	if decision.Decision == policy.DecisionDeny {
		writeError(w, http.StatusForbidden, "policy_denied", decision.Reason)
		return
	}
	if hasDeferredUpload && s.deps.Artifacts == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "artifact store is not configured")
		return
	}
	argsJSON, _ := canonicalJSONString(v2JSONMarshalBytes(argsMap))
	hash, err := sessionApprovalHash(action, session.EngagementID, session.ID, risk, argsJSON, session.ImageRef, session.SegmentID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to compute approval hash")
		return
	}
	if decision.Decision == policy.DecisionStepUp {
		if approvalID == "" {
			proposal, _ := canonicalJSONString(v2JSONMarshalBytes(map[string]any{
				"op": action, "session_id": session.ID, "args": json.RawMessage(argsJSON),
			}))
			pending, rerr := s.requestStepUpApproval(r.Context(), session.EngagementID, session.ID, "", domain.ApprovalKindSessionAction, hash, risk,
				"session "+action+" on "+session.ID, proposal, requiredClassesForDecision(decision, domain.ApprovalKindSessionAction))
			if rerr != nil {
				sessionApprovalError(w, rerr)
				return
			}
			writeStepUpRequired(w, pending, requiredClassesForDecision(decision, domain.ApprovalKindSessionAction), decision.Reason)
			return
		}
		if !s.consumeStepUpApproval(w, r, approvalID, approvalHash, hash, "operator", "session_action:"+act.ID) {
			return
		}
		act.ApprovalID = approvalID
	} else if approvalID == "" {
		act.ApprovalID = ""
	}
	if hasDeferredUpload {
		art, aerr := s.deps.Artifacts.Put(r.Context(), session.RunID, "session_upload_input:"+session.ID, domain.ArtifactUntrusted, "text/plain", []byte(deferredUploadContent))
		if aerr != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", "failed to stage upload content")
			return
		}
		b, _ := json.Marshal(map[string]any{"path": deferredUploadPath, "artifact_id": art.ID})
		act.InputJSON = string(b)
	}
	if err := s.deps.Store.CreateSessionAction(r.Context(), act); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "session action already exists")
			return
		}
		writeStoreErr(w, err, "session not found")
		return
	}
	jobID, err := s.deps.Engine.EnqueueSessionOp(r.Context(), engine.SessionOpPayload{
		Op:           action,
		SessionID:    session.ID,
		ActionID:     act.ID,
		ApprovalID:   act.ApprovalID,
		ApprovalHash: approvalHash,
	})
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
	})
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func (s *Server) listSessionActions(w http.ResponseWriter, r *http.Request) {
	sessionID := chi.URLParam(r, "id")
	if _, err := s.deps.Store.GetSession(r.Context(), sessionID); err != nil {
		writeStoreErr(w, err, "session not found")
		return
	}
	actions, err := s.deps.Store.ListSessionActionsBySession(r.Context(), sessionID)
	if err != nil {
		writeStoreErr(w, err, "session not found")
		return
	}
	redacted := make([]domain.SessionAction, 0, len(actions))
	for _, action := range actions {
		redacted = append(redacted, s.redactedSessionAction(action))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": redacted})
}

func (s *Server) getSessionLogs(w http.ResponseWriter, r *http.Request) {
	sessionID := chi.URLParam(r, "id")
	session, err := s.deps.Store.GetSession(r.Context(), sessionID)
	if err != nil {
		writeStoreErr(w, err, "session not found")
		return
	}
	artifactID := strings.TrimSpace(session.LogsArtifactID)
	if artifactID == "" {
		if actions, aerr := s.deps.Store.ListSessionActionsBySession(r.Context(), sessionID); aerr == nil {
			for i := len(actions) - 1; i >= 0; i-- {
				if id := strings.TrimSpace(actions[i].OutputArtifactID); id != "" {
					artifactID = id
					break
				}
			}
		}
	}
	if artifactID == "" {
		writeError(w, http.StatusNotFound, "not_found", "session logs not found")
		return
	}
	if s.deps.Artifacts == nil || s.deps.Artifacts.Records == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "artifact store is not configured")
		return
	}
	data, _, err := s.deps.Artifacts.Read(r.Context(), artifactID, 4<<20)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "session logs not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to read session logs")
		return
	}
	data = s.apiRedactor().RedactBytes(data)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}
