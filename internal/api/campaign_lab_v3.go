package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"pwnix/internal/artifacts"
	"pwnix/internal/campaign"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// V3 campaign lab creation, source archive upload and verified-lab live plan
// promotion endpoints. They are additive to the V4 platform lab routes and
// never require a schema migration.

const campaignLabSourceProvenancePrefix = "campaign_lab_source:"

// campaignLabResponseSpec masks seeded account credential references in the
// API spec/spec_json views (the stored lab row retains the vault reference ID
// for the engine; operators see roles/usernames masked as well in the UI).
func campaignLabResponseSpec(raw string, red *vault.Redactor) (any, string) {
	safeRaw := redactJSONRaw(raw, red)
	var obj map[string]any
	if err := json.Unmarshal([]byte(safeRaw), &obj); err != nil {
		return redactJSONValueForResponse(raw, red), safeRaw
	}
	changed := false
	if seeds, ok := obj["seed_accounts"].([]any); ok {
		for _, item := range seeds {
			seed, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if _, exists := seed["credential_ref"]; exists {
				seed["credential_ref"] = "[MASKED:lab_seed]"
				changed = true
			}
		}
	}
	if !changed {
		return redactJSONValueForResponse(raw, red), safeRaw
	}
	encoded, err := json.Marshal(obj)
	if err != nil {
		return redactJSONValueForResponse(raw, red), safeRaw
	}
	return obj, string(encoded)
}

func v3LabRequestHasPlatformFields(req platformLabCreateRequest) bool {
	return strings.TrimSpace(req.TargetID) != "" ||
		strings.TrimSpace(req.AppArtifactID) != "" ||
		strings.TrimSpace(req.IAPFixtureID) != "" ||
		strings.TrimSpace(req.Profile) != "" ||
		len(req.Steps) > 0 || len(req.RequiredGoals) > 0
}

func (s *Server) validateCampaignLabSourceArtifact(r *http.Request, engagementID, artifactID string) error {
	if s.deps.Store == nil {
		return &httpStatusError{status: http.StatusServiceUnavailable, code: "unavailable", message: "store is not configured"}
	}
	art, err := s.deps.Store.GetArtifact(r.Context(), artifactID)
	if errors.Is(err, store.ErrNotFound) {
		return &httpStatusError{status: http.StatusNotFound, code: "not_found", message: "source artifact not found"}
	}
	if err != nil {
		return err
	}
	if strings.HasPrefix(art.Provenance, campaignLabSourceProvenancePrefix) &&
		art.Provenance != campaignLabSourceProvenancePrefix+engagementID {
		return &httpStatusError{status: http.StatusForbidden, code: "forbidden", message: "source artifact belongs to another engagement"}
	}
	if strings.TrimSpace(art.RunID) != "" {
		run, rerr := s.deps.Store.GetRun(r.Context(), art.RunID)
		if rerr == nil {
			if run.EngagementID != engagementID {
				return &httpStatusError{status: http.StatusForbidden, code: "forbidden", message: "source artifact belongs to another engagement"}
			}
		} else if !errors.Is(rerr, store.ErrNotFound) {
			return rerr
		}
	}
	return nil
}

func (s *Server) resolveV3LabPlan(r *http.Request, engagementID, requestedPlanID string) (string, error) {
	if s.deps.Store == nil {
		return "", &httpStatusError{status: http.StatusServiceUnavailable, code: "unavailable", message: "store is not configured"}
	}
	planID := strings.TrimSpace(requestedPlanID)
	if planID != "" {
		plan, err := s.deps.Store.GetCampaignPlan(r.Context(), planID)
		if errors.Is(err, store.ErrNotFound) {
			return "", &httpStatusError{status: http.StatusConflict, code: "campaign_conflict", message: "campaign lab plan not found"}
		}
		if err != nil {
			return "", err
		}
		if plan.EngagementID != engagementID || (plan.Status != domain.CampaignPlanApproved && plan.Status != domain.CampaignPlanRunning) {
			return "", &httpStatusError{status: http.StatusConflict, code: "campaign_conflict", message: "campaign lab requires an approved plan"}
		}
		return plan.ID, nil
	}
	if state, err := s.deps.Store.GetCampaignState(r.Context(), engagementID); err == nil {
		if pid := strings.TrimSpace(state.CurrentPlanID); pid != "" {
			if plan, perr := s.deps.Store.GetCampaignPlan(r.Context(), pid); perr == nil &&
				plan.EngagementID == engagementID &&
				(plan.Status == domain.CampaignPlanApproved || plan.Status == domain.CampaignPlanRunning) {
				return plan.ID, nil
			}
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	if plan, err := s.deps.Store.GetLatestApprovedCampaignPlan(r.Context(), engagementID); err == nil {
		if plan.EngagementID == engagementID {
			return plan.ID, nil
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	return "", nil
}

func (s *Server) postV3CampaignLab(w http.ResponseWriter, r *http.Request, engagementID string, req platformLabCreateRequest) {
	if v3LabRequestHasPlatformFields(req) {
		writeError(w, http.StatusBadRequest, "bad_request", "V3 lab request must not include platform lab fields")
		return
	}
	if req.Port == nil {
		writeError(w, http.StatusBadRequest, "bad_request", "lab spec port is required")
		return
	}
	red := s.v4Redactor()
	spec := campaign.LabSpec{
		SourceArtifactID:      strings.TrimSpace(red.RedactString(req.SourceArtifactID)),
		Kind:                  strings.TrimSpace(req.Kind),
		ServiceName:           strings.TrimSpace(req.ServiceName),
		Port:                  *req.Port,
		SourcePath:            strings.TrimSpace(red.RedactString(req.SourcePath)),
		SeedAccounts:          req.SeedAccounts,
		VictimBrowserRequired: req.VictimBrowserRequired,
		Notes:                 red.RedactString(req.Notes),
	}
	for i := range spec.SeedAccounts {
		spec.SeedAccounts[i].Username = red.RedactString(spec.SeedAccounts[i].Username)
		spec.SeedAccounts[i].CredentialRef = strings.TrimSpace(red.RedactString(spec.SeedAccounts[i].CredentialRef))
	}
	if err := campaign.ValidateLabSpec(spec); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", s.campaignRedact(err.Error()))
		return
	}
	canonical, err := campaign.MarshalLabSpec(spec)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", s.campaignRedact(err.Error()))
		return
	}
	if spec.SourceArtifactID != "" {
		if err := s.validateCampaignLabSourceArtifact(r, engagementID, spec.SourceArtifactID); err != nil {
			writeV4Err(w, err, "source artifact not found")
			return
		}
		if s.deps.Artifacts == nil {
			writeError(w, http.StatusServiceUnavailable, "unavailable", "artifact store is not configured")
			return
		}
	}
	planID, err := s.resolveV3LabPlan(r, engagementID, req.PlanID)
	if err != nil {
		writeV4Err(w, err, "campaign lab plan not found")
		return
	}
	seedRefs := make([]string, 0, len(spec.SeedAccounts))
	for _, seed := range spec.SeedAccounts {
		if ref := strings.TrimSpace(seed.CredentialRef); ref != "" {
			seedRefs = append(seedRefs, ref)
		}
	}
	credJSON, err := json.Marshal(seedRefs)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	now := s.v4Now()
	lab := domain.CampaignLab{
		ID: uuid.NewString(), EngagementID: engagementID, PlanID: planID,
		SourceArtifactID: spec.SourceArtifactID, Status: domain.LabPlanned,
		SpecJSON: canonical, CredentialsRefsJSON: string(credJSON),
		RuntimeRefsJSON: "{}", EvidenceRefsJSON: "[]", CreatedAt: now, UpdatedAt: now,
	}
	if err := s.deps.Store.CreateCampaignLab(r.Context(), lab); err != nil {
		writeV4RequestErr(w, err, "campaign lab not found")
		return
	}
	s.recordOperatorAuditEvent(r, "campaign_lab_created", map[string]any{
		"engagement_id": engagementID, "lab_id": lab.ID, "kind": spec.Kind,
		"source_artifact_id": lab.SourceArtifactID, "plan_id": lab.PlanID,
		"seed_account_count": len(spec.SeedAccounts),
	}, now)
	specView, specJSONView := campaignLabResponseSpec(lab.SpecJSON, red)
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":                 lab.ID,
		"lab_id":             lab.ID,
		"engagement_id":      lab.EngagementID,
		"plan_id":            lab.PlanID,
		"source_artifact_id": lab.SourceArtifactID,
		"status":             string(lab.Status),
		"spec":               specView,
		"spec_json":          specJSONView,
		"credentials_refs_masked": func() []string {
			out := make([]string, len(seedRefs))
			for i := range out {
				out[i] = "[MASKED:lab_seed]"
			}
			return out
		}(),
		"created_at": lab.CreatedAt,
		"updated_at": lab.UpdatedAt,
	})
}

type campaignLabSourceResponse struct {
	ArtifactID   string `json:"artifact_id"`
	ID           string `json:"id"`
	EngagementID string `json:"engagement_id"`
	Size         int64  `json:"size"`
	SHA256       string `json:"sha256"`
	MediaType    string `json:"media_type"`
}

func campaignLabSourceUploadAllowed(filename, contentType string) bool {
	lower := strings.ToLower(strings.TrimSpace(filename))
	if !(strings.HasSuffix(lower, ".zip") || strings.HasSuffix(lower, ".tar") ||
		strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz")) {
		return false
	}
	mt := strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	switch mt {
	case "", "application/octet-stream", "application/zip", "application/x-zip-compressed",
		"application/x-tar", "application/gzip", "application/x-gzip", "application/x-tgz":
		return true
	default:
		return false
	}
}

func campaignLabSourceMediaType(filename, fallback string) string {
	lower := strings.ToLower(strings.TrimSpace(filename))
	switch {
	case strings.HasSuffix(lower, ".zip"):
		return "application/zip"
	case strings.HasSuffix(lower, ".tar"):
		return "application/x-tar"
	case strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".tgz"):
		return "application/gzip"
	}
	fallback = strings.TrimSpace(strings.Split(fallback, ";")[0])
	if fallback == "" || len(fallback) > 127 {
		return "application/octet-stream"
	}
	return fallback
}

// postCampaignLabSource uploads one untrusted source archive artifact for a
// V3 campaign lab. Extraction happens later inside the isolated lab job.
func (s *Server) postCampaignLabSource(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	engagementID := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeV4Err(w, err, "engagement not found")
		return
	}
	if s.deps.Artifacts == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "artifact store is not configured")
		return
	}
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if !strings.HasPrefix(ct, "multipart/form-data") {
		writeError(w, http.StatusBadRequest, "bad_request", "multipart/form-data upload is required")
		return
	}
	maxBytes := campaign.EffectiveLabSourceMaxBytes(0)
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes+1<<20)
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid multipart upload")
		return
	}
	if r.MultipartForm != nil {
		defer func() { _ = r.MultipartForm.RemoveAll() }()
		for key := range r.MultipartForm.Value {
			writeError(w, http.StatusBadRequest, "bad_request", "unexpected multipart field: "+key)
			return
		}
	}
	if r.MultipartForm == nil || len(r.MultipartForm.File) != 1 {
		writeError(w, http.StatusBadRequest, "bad_request", "exactly one source archive file is required")
		return
	}
	var fileHeader = r.MultipartForm.File["file"]
	if len(fileHeader) == 0 {
		for _, files := range r.MultipartForm.File {
			fileHeader = files
			break
		}
	}
	if len(fileHeader) != 1 {
		writeError(w, http.StatusBadRequest, "bad_request", "exactly one source archive file is required")
		return
	}
	if !campaignLabSourceUploadAllowed(fileHeader[0].Filename, fileHeader[0].Header.Get("Content-Type")) {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "source archive must be a ZIP or tar archive")
		return
	}
	file, err := fileHeader[0].Open()
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "could not read uploaded file")
		return
	}
	defer file.Close()
	mediaType := campaignLabSourceMediaType(fileHeader[0].Filename, fileHeader[0].Header.Get("Content-Type"))
	art, err := s.deps.Artifacts.PutReader(r.Context(), "", campaignLabSourceProvenancePrefix+engagementID,
		domain.ArtifactUntrusted, mediaType, io.LimitReader(file, maxBytes+1), maxBytes)
	if err != nil {
		if errors.Is(err, artifacts.ErrTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "too_large", "source archive exceeds the configured size limit")
			return
		}
		writeError(w, http.StatusBadRequest, "bad_request", "source archive upload failed")
		return
	}
	if art.Size == 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "source archive is empty")
		return
	}
	now := s.v4Now()
	s.recordOperatorAuditEvent(r, "campaign_lab_source_uploaded", map[string]any{
		"engagement_id": engagementID, "artifact_id": art.ID,
		"size": art.Size, "sha256": art.SHA256, "media_type": art.MediaType,
	}, now)
	writeJSON(w, http.StatusCreated, campaignLabSourceResponse{
		ArtifactID: art.ID, ID: art.ID, EngagementID: engagementID,
		Size: art.Size, SHA256: art.SHA256, MediaType: art.MediaType,
	})
}

type campaignLabPromoteRequest struct {
	OpsecPlan   string `json:"opsec_plan"`
	GoalSummary string `json:"goal_summary,omitempty"`
}

func (s *Server) promoteCampaignLabLive(w http.ResponseWriter, r *http.Request) {
	svc, _, ok := s.requireCampaignServices(w)
	if !ok {
		return
	}
	engagementID, _, _, ok := s.loadCampaignTarget(w, r)
	if !ok {
		return
	}
	labID := strings.TrimSpace(chi.URLParam(r, "lab_id"))
	if labID == "" || len(labID) > 128 {
		writeError(w, http.StatusBadRequest, "bad_request", "lab_id is required")
		return
	}
	lab, err := s.deps.Store.GetCampaignLab(r.Context(), labID)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "campaign lab not found")
		return
	}
	if err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	if lab.EngagementID != engagementID {
		writeError(w, http.StatusNotFound, "not_found", "campaign lab not found")
		return
	}
	var req campaignLabPromoteRequest
	if err := decodeCampaignJSON(w, r, &req, false); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if strings.TrimSpace(req.OpsecPlan) == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "opsec_plan is required")
		return
	}
	plan, err := svc.ProposeLivePlanFromLab(r.Context(), engagementID, campaign.LabPromotionInput{
		LabID: labID, OpsecPlan: req.OpsecPlan, GoalSummary: req.GoalSummary,
	})
	if err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	state, err := s.deps.Store.GetCampaignState(r.Context(), engagementID)
	if err != nil {
		s.writeCampaignErr(w, err)
		return
	}
	s.recordOperatorAuditEvent(r, "campaign_lab_live_plan_proposed", map[string]any{
		"engagement_id": engagementID, "lab_id": labID, "plan_id": plan.ID,
		"content_hash": plan.ContentHash,
	}, s.v4Now())
	writeJSON(w, http.StatusCreated, map[string]any{
		"engagement_id": engagementID,
		"lab_id":        labID,
		"plan_id":       plan.ID,
		"brief_id":      plan.BriefID,
		"kind":          string(plan.Kind),
		"iteration":     plan.Iteration,
		"status":        string(plan.Status),
		"content_hash":  plan.ContentHash,
		"state":         string(state.State),
	})
}
