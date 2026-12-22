package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/platform"
	"pwnix/internal/store"
)

type reaAnalysisCreateRequest struct {
	ArtifactID     string `json:"artifact_id"`
	ProviderID     string `json:"provider_id,omitempty"`
	TargetKind     string `json:"target_kind,omitempty"`
	RunID          string `json:"run_id,omitempty"`
	NodeID         string `json:"node_id,omitempty"`
	ScopeRef       string `json:"scope_ref,omitempty"`
	ApprovalID     string `json:"approval_id,omitempty"`
	FindingID      string `json:"finding_id,omitempty"`
	Command        string `json:"command,omitempty"`
	MaxBytes       int64  `json:"max_bytes,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
}

func allowedREACommandForTargetKind(kind domain.AppTargetKind) string {
	switch kind {
	case domain.AppTargetMobileAndroid:
		return "inspect-android-package"
	case domain.AppTargetDesktopElectron:
		return "analyze-javascript-application"
	default:
		return "inspect-artifact"
	}
}

type reaAnalysisViewResponse struct {
	ID                 string    `json:"id"`
	EngagementID       string    `json:"engagement_id"`
	ArtifactID         string    `json:"artifact_id"`
	ProviderID         string    `json:"provider_id"`
	TargetKind         string    `json:"target_kind"`
	Status             string    `json:"status"`
	RequestJSON        string    `json:"request_json"`
	EvidenceArtifactID string    `json:"evidence_artifact_id,omitempty"`
	CoverageJSON       string    `json:"coverage_json"`
	EvidenceIDs        []string  `json:"evidence_ids"`
	Limitations        []string  `json:"limitations"`
	ErrorCode          string    `json:"error_code,omitempty"`
	ErrorDetail        string    `json:"error_detail,omitempty"`
	StartedAt          time.Time `json:"started_at,omitempty"`
	CompletedAt        time.Time `json:"completed_at,omitempty"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

func (s *Server) reaAnalysisView(a domain.REAAnalysis) reaAnalysisViewResponse {
	r := s.v4Redactor()
	return reaAnalysisViewResponse{
		ID:                 a.ID,
		EngagementID:       a.EngagementID,
		ArtifactID:         a.ArtifactID,
		ProviderID:         a.ProviderID,
		TargetKind:         string(a.TargetKind),
		Status:             string(a.Status),
		RequestJSON:        redactJSONRaw(a.RequestJSON, r),
		EvidenceArtifactID: a.EvidenceArtifactID,
		CoverageJSON:       redactJSONRaw(a.CoverageJSON, r),
		EvidenceIDs:        append([]string{}, a.EvidenceIDs...),
		Limitations:        v4RedactStringList(a.Limitations, r),
		ErrorCode:          r.RedactString(a.ErrorCode),
		ErrorDetail:        r.RedactString(a.ErrorDetail),
		StartedAt:          a.StartedAt,
		CompletedAt:        a.CompletedAt,
		CreatedAt:          a.CreatedAt,
		UpdatedAt:          a.UpdatedAt,
	}
}

func (s *Server) scopeRefOwnedByEngagement(ctx context.Context, engagementID, scopeRef string) (bool, error) {
	if strings.TrimSpace(scopeRef) == "" || scopeRef != strings.TrimSpace(scopeRef) || len(scopeRef) > 256 || strings.Contains(scopeRef, "*") {
		return false, nil
	}
	rules, err := s.deps.Store.ListScopeRules(ctx, engagementID)
	if err != nil {
		return false, err
	}
	for _, rule := range rules {
		if rule.ID != scopeRef {
			continue
		}
		if rule.EngagementID != "" && rule.EngagementID != engagementID {
			return false, nil
		}
		if rule.Type == domain.ScopeExclude {
			return false, nil
		}
		return true, nil
	}
	brief, err := s.deps.Store.GetCampaignBrief(ctx, scopeRef)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if brief == nil || brief.EngagementID != engagementID || brief.Status != domain.CampaignBriefApproved {
		return false, nil
	}
	return true, nil
}

func (s *Server) validateREARequestBindings(ctx context.Context, engagementID string, req reaAnalysisCreateRequest) error {
	if scopeRef := strings.TrimSpace(req.ScopeRef); scopeRef != "" {
		if scopeRef != req.ScopeRef || strings.Contains(scopeRef, "*") || len(scopeRef) > 256 {
			return platform.NewError(platform.CodeTargetEvidenceScopeDenied, "scope_ref binding is invalid")
		}
		ok, err := s.scopeRefOwnedByEngagement(ctx, engagementID, scopeRef)
		if err != nil {
			return err
		}
		if !ok {
			return platform.NewError(platform.CodeTargetEvidenceScopeDenied, "scope_ref does not belong to the engagement")
		}
	}
	if approvalID := strings.TrimSpace(req.ApprovalID); approvalID != "" {
		if approvalID != req.ApprovalID || strings.Contains(approvalID, "*") || len(approvalID) > 256 {
			return platform.NewError(platform.CodeTargetEvidenceScopeDenied, "approval_id binding is invalid")
		}
		apr, err := s.deps.Store.GetApproval(ctx, approvalID)
		if errors.Is(err, store.ErrNotFound) {
			return platform.NewError(platform.CodeApprovalRequired, "approval is not registered")
		}
		if err != nil {
			return err
		}
		if apr.EngagementID != engagementID {
			return platform.NewError(platform.CodeApprovalRequired, "approval belongs to another engagement")
		}
		if apr.Status != domain.ApprovalApproved {
			return platform.NewError(platform.CodeApprovalRequired, "approval is not approved")
		}
		if !apr.ExpiresAt.IsZero() && !s.v4Now().Before(apr.ExpiresAt.UTC()) {
			return platform.NewError(platform.CodeApprovalRequired, "approval is expired")
		}
	}
	if findingID := strings.TrimSpace(req.FindingID); findingID != "" {
		if findingID != req.FindingID || strings.Contains(findingID, "*") {
			return platform.NewError(platform.CodeTargetEvidenceScopeDenied, "finding_id binding is invalid")
		}
		finding, err := s.deps.Store.GetFinding(ctx, findingID)
		if errors.Is(err, store.ErrNotFound) {
			return platform.NewError(platform.CodeTargetEvidenceScopeDenied, "finding is not bound to the engagement")
		}
		if err != nil {
			return err
		}
		if finding.EngagementID != engagementID {
			return platform.NewError(platform.CodeTargetEvidenceScopeDenied, "finding belongs to another engagement")
		}
	}
	return nil
}

func (s *Server) resolveREAProviderForAPI(ctx context.Context, providerID string) (*domain.REAProvider, error) {
	settings, err := s.loadV4PlatformSettings(ctx)
	if err != nil {
		return nil, err
	}
	if providerID != "" {
		p, gerr := s.deps.Store.GetREAProvider(ctx, providerID)
		if errors.Is(gerr, store.ErrNotFound) {
			return nil, store.ErrNotFound
		}
		if gerr != nil {
			return nil, gerr
		}
		if err := validateREAProviderUsable(p, s.commercialAcknowledged(settings, p.ID, p.Name)); err != nil {
			return nil, err
		}
		return p, nil
	}
	list, err := s.deps.Store.ListREAProviders(ctx)
	if err != nil {
		return nil, err
	}
	for i := range list {
		p := list[i]
		if p.Status != domain.REAProviderVerified && p.Status != domain.REAProviderAvailable {
			continue
		}
		if err := validateREAProviderUsable(&p, s.commercialAcknowledged(settings, p.ID, p.Name)); err == nil {
			return &p, nil
		}
	}
	if len(list) > 0 {
		p := list[0]
		if err := validateREAProviderUsable(&p, s.commercialAcknowledged(settings, p.ID, p.Name)); err != nil {
			return nil, err
		}
		return &p, nil
	}
	return nil, platform.NewError(platform.CodeREAProviderUnavailable, "no verified REA provider is configured")
}

func (s *Server) requireREACapabilityForAPI(ctx context.Context) error {
	row, err := s.deps.Store.GetCapability(ctx, string(platform.CapREAProvider))
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return platform.Wrap(platform.CodeCapabilityProbeFailed, err, "resolve REA capability")
	}
	if row.Status == domain.CapabilityAvailable {
		return nil
	}
	return platform.CapabilityUnavailableError(platform.CapREAProvider, platform.CapabilityStatus(row.Status), row.Reason)
}

func canonicalREARequestJSON(req reaAnalysisCreateRequest) (string, error) {
	payload := map[string]any{}
	for key, value := range map[string]string{
		"scope_ref": req.ScopeRef, "approval_id": req.ApprovalID,
		"finding_id": req.FindingID, "run_id": req.RunID,
		"node_id": req.NodeID, "command": req.Command,
	} {
		if strings.TrimSpace(value) != "" {
			payload[key] = value
		}
	}
	if req.MaxBytes > 0 {
		payload["max_bytes"] = req.MaxBytes
	}
	if req.TimeoutSeconds > 0 {
		payload["timeout_seconds"] = req.TimeoutSeconds
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func activeREAJobForAnalysis(ctx context.Context, st *store.Store, analysisID string) (string, error) {
	jobs, err := st.ListActiveJobsByKind(ctx, engine.JobKindREAAnalysis)
	if err != nil {
		return "", err
	}
	for _, job := range jobs {
		var payload struct {
			AnalysisID string `json:"analysis_id"`
		}
		if err := json.Unmarshal(job.Payload, &payload); err != nil {
			continue
		}
		if payload.AnalysisID == analysisID {
			return job.ID, nil
		}
	}
	return "", nil
}

func (s *Server) postREAAnalysis(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	engagementID := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeV4Err(w, err, "engagement not found")
		return
	}
	var req reaAnalysisCreateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if strings.TrimSpace(req.ArtifactID) == "" || strings.TrimSpace(req.ArtifactID) != req.ArtifactID {
		writeV4Code(w, http.StatusBadRequest, platform.CodeAppArtifactInvalid)
		return
	}
	app, err := s.deps.Store.GetAppArtifact(r.Context(), req.ArtifactID)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "app artifact not found")
		return
	}
	if err != nil {
		writeV4Err(w, err, "app artifact not found")
		return
	}
	if app.EngagementID != engagementID {
		writeError(w, http.StatusNotFound, "not_found", "app artifact not found")
		return
	}
	if app.Status != domain.AppArtifactValidated {
		writeV4Code(w, http.StatusBadRequest, platform.CodeAppArtifactInvalid)
		return
	}
	targetKindRaw := strings.TrimSpace(req.TargetKind)
	if targetKindRaw == "" {
		targetKindRaw = string(app.TargetKind)
	}
	kind := domain.AppTargetKind(targetKindRaw)
	if !kind.Valid() {
		writeV4Code(w, http.StatusBadRequest, platform.CodeUnsupportedTargetKind)
		return
	}
	if kind != app.TargetKind {
		writeV4Code(w, http.StatusBadRequest, platform.CodeAppArtifactInvalid)
		return
	}
	if req.Command != "" {
		allowed := allowedREACommandForTargetKind(kind)
		if req.Command != allowed {
			writeError(w, http.StatusBadRequest, "bad_request", "command is not allowed for the target kind")
			return
		}
	}
	if req.MaxBytes < 0 || req.TimeoutSeconds < 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "max_bytes and timeout_seconds must not be negative")
		return
	}
	providerID := strings.TrimSpace(req.ProviderID)
	if providerID != "" && providerID != req.ProviderID {
		writeError(w, http.StatusBadRequest, "bad_request", "provider_id is invalid")
		return
	}
	provider, err := s.resolveREAProviderForAPI(r.Context(), providerID)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "REA provider not found")
		return
	}
	if err != nil {
		writeV4Err(w, err, "REA provider not found")
		return
	}
	if err := s.requireREACapabilityForAPI(r.Context()); err != nil {
		writeV4Err(w, err, "REA provider not found")
		return
	}
	if req.RunID != "" && !s.validateEngagementRunRef(w, r, engagementID, req.RunID) {
		return
	}
	if req.NodeID != "" && !s.validateEngagementNodeRef(w, r, engagementID, req.NodeID) {
		return
	}
	if err := s.validateREARequestBindings(r.Context(), engagementID, req); err != nil {
		writeV4Err(w, err, "REA provider not found")
		return
	}
	requestJSON, err := canonicalREARequestJSON(req)
	if err != nil {
		writeV4Err(w, err, "analysis not found")
		return
	}
	enq, ok := s.deps.Engine.(REAEnqueuer)
	if !ok || s.deps.Engine == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "REA job enqueuer is not configured")
		return
	}
	s.v4Mu.Lock()
	defer s.v4Mu.Unlock()
	existingList, err := s.deps.Store.ListREAAnalyses(r.Context(), engagementID)
	if err != nil {
		writeV4Err(w, err, "analysis not found")
		return
	}
	for i := range existingList {
		a := existingList[i]
		if a.Status != domain.REAAnalysisQueued && a.Status != domain.REAAnalysisRunning {
			continue
		}
		if a.ArtifactID != app.ID || a.TargetKind != kind || a.ProviderID != provider.ID || a.RequestJSON != requestJSON {
			continue
		}
		jobID, jerr := activeREAJobForAnalysis(r.Context(), s.deps.Store, a.ID)
		if jerr != nil {
			writeV4Err(w, jerr, "analysis not found")
			return
		}
		if jobID == "" {
			jobID, jerr = enq.EnqueueREAAnalysis(r.Context(), engine.REAAnalysisPayload{
				EngagementID: engagementID, AnalysisID: a.ID, ProviderID: provider.ID,
				ArtifactID: app.ID, TargetKind: string(kind),
				RunID: strings.TrimSpace(req.RunID), NodeID: strings.TrimSpace(req.NodeID),
			})
			if jerr != nil {
				writeV4Err(w, jerr, "analysis not found")
				return
			}
			s.recordOperatorAuditEvent(r, "rea_analysis_queued", map[string]any{
				"engagement_id": engagementID, "analysis_id": a.ID, "job_id": jobID,
				"artifact_id": app.ID, "provider_id": provider.ID, "target_kind": string(kind),
			}, s.v4Now())
		}
		writeJSON(w, http.StatusAccepted, map[string]any{
			"analysis_id": a.ID, "job_id": jobID, "status": string(a.Status),
			"engagement_id": engagementID, "artifact_id": app.ID,
			"provider_id": provider.ID, "target_kind": string(kind),
		})
		return
	}
	now := s.v4Now()
	analysis := domain.REAAnalysis{
		ID: "rea_" + uuid.NewString(), EngagementID: engagementID, ArtifactID: app.ID,
		ProviderID: provider.ID, TargetKind: kind, Status: domain.REAAnalysisQueued,
		RequestJSON: requestJSON, CoverageJSON: "{}", EvidenceIDs: []string{},
		Limitations: []string{}, CreatedAt: now, UpdatedAt: now,
	}
	if err := s.deps.Store.CreateREAAnalysis(r.Context(), analysis); err != nil {
		writeV4RequestErr(w, err, "analysis not found")
		return
	}
	payload := engine.REAAnalysisPayload{
		EngagementID: engagementID, AnalysisID: analysis.ID, ProviderID: provider.ID,
		ArtifactID: app.ID, TargetKind: string(kind),
		RunID: strings.TrimSpace(req.RunID), NodeID: strings.TrimSpace(req.NodeID),
	}
	jobID, err := enq.EnqueueREAAnalysis(r.Context(), payload)
	if err != nil {
		code := platform.Code(err)
		if code == "" {
			code = "enqueue_failed"
		}
		_ = s.deps.Store.UpdateREAAnalysisStatus(r.Context(), analysis.ID, domain.REAAnalysisRunning, "", "")
		_ = s.deps.Store.UpdateREAAnalysisStatus(r.Context(), analysis.ID, domain.REAAnalysisFailed, code, "")
		writeV4Err(w, err, "analysis not found")
		return
	}
	s.recordOperatorAuditEvent(r, "rea_analysis_queued", map[string]any{
		"engagement_id": engagementID, "analysis_id": analysis.ID, "job_id": jobID,
		"artifact_id": app.ID, "provider_id": provider.ID, "target_kind": string(kind),
	}, now)
	w.Header().Set("Location", "/api/v1/rea-analyses/"+analysis.ID)
	writeJSON(w, http.StatusAccepted, map[string]any{
		"analysis_id": analysis.ID, "job_id": jobID, "status": string(analysis.Status),
		"engagement_id": engagementID, "artifact_id": app.ID,
		"provider_id": provider.ID, "target_kind": string(kind),
	})
}

func (s *Server) listREAAnalyses(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	engagementID := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeV4Err(w, err, "engagement not found")
		return
	}
	rows, err := s.deps.Store.ListREAAnalyses(r.Context(), engagementID)
	if err != nil {
		writeV4Err(w, err, "analysis not found")
		return
	}
	out := make([]reaAnalysisViewResponse, 0, len(rows))
	for _, row := range rows {
		out = append(out, s.reaAnalysisView(row))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) getREAAnalysis(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	analysis, err := s.deps.Store.GetREAAnalysis(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "analysis not found")
		return
	}
	if err != nil {
		writeV4Err(w, err, "analysis not found")
		return
	}
	writeJSON(w, http.StatusOK, s.reaAnalysisView(*analysis))
}
